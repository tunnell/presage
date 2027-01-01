use std::cell::RefCell;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use async_channel::unbounded;
use async_executor::LocalExecutor;
use base64::prelude::*;
use futures::StreamExt;
use presage::libsignal_service::attachment_cipher::encrypt_in_place;
use presage::libsignal_service::content::ContentBody;
use presage::libsignal_service::prelude::{ProfileKey, ProtobufMessage, Uuid, phonenumber};
use presage::libsignal_service::profile_cipher::ProfileCipher;
use presage::libsignal_service::profile_name::ProfileName;
use presage::libsignal_service::protocol::*;
use presage::libsignal_service::transport::{
    self, BasicAuth, HeaderMap, HttpClient, HttpError, HttpRequest, HttpResponse, StatusCode,
    WebSocketChannels, WsFrame,
};
use presage::manager::{Manager, Registered};
use presage::model::{contacts::Contact, messages::Received};
use presage::proto::{
    AttachmentPointer, ContactDetails, Content, DataMessage, Envelope, GroupContextV2, SyncMessage,
    WebSocketMessage, WebSocketRequestMessage, WebSocketResponseMessage,
    attachment_pointer::AttachmentIdentifier, envelope, sync_message, web_socket_message::Type,
};
use presage::store::{ContentsStore, StateStore, Store};

use crate::{OnNewIdentity, SqliteStore};

const OWN: Uuid = Uuid::from_u128(1);
const OWN_NUMBER: Uuid = Uuid::from_u128(2);
const KNOWN: Uuid = Uuid::from_u128(3);
const LISTED: Uuid = Uuid::from_u128(4);
const PROFILE_KEY: [u8; 32] = [1; 32];

#[derive(Default)]
struct FakeServer {
    envelopes: Vec<Vec<u8>>,
    contact_list: Vec<u8>,
}

fn request(path: &str, body: Option<Vec<u8>>) -> WsFrame {
    let request = WebSocketRequestMessage {
        verb: Some("PUT".into()),
        path: Some(path.into()),
        id: Some(1),
        body,
        ..Default::default()
    };
    let message = WebSocketMessage {
        r#type: Some(Type::Request.into()),
        request: Some(request),
        ..Default::default()
    };
    WsFrame::Binary(message.encode_to_vec())
}

#[async_trait::async_trait(?Send)]
impl HttpClient for FakeServer {
    async fn execute(&self, _: HttpRequest) -> Result<HttpResponse, HttpError> {
        Ok(HttpResponse {
            status: StatusCode::OK,
            headers: HeaderMap::new(),
            body: self.contact_list.clone(),
        })
    }

    async fn connect_websocket(
        &self,
        _: url::Url,
        _: HeaderMap,
        auth: Option<BasicAuth>,
    ) -> Result<WebSocketChannels, HttpError> {
        let (outgoing, from_client) = unbounded();
        let (to_client, incoming) = unbounded();
        if auth.is_some() {
            for envelope in &self.envelopes {
                let frame = request("/api/v1/message", Some(envelope.clone()));
                to_client.try_send(Ok(frame)).unwrap();
            }
            let frame = request("/api/v1/queue/empty", None);
            to_client.try_send(Ok(frame)).unwrap();
        }
        let name = ProfileName {
            given_name: "newcomer",
            family_name: None,
        };
        let name = ProfileCipher::new(ProfileKey::create(PROFILE_KEY))
            .encrypt_name(name, &mut rand::rng())
            .unwrap();
        let body = serde_json::json!({
            "count": 100, "pqCount": 100,
            "name": BASE64_STANDARD.encode(name), "capabilities": {},
        });
        let body = body.to_string().into_bytes();
        presage::spawn_detached(async move {
            while let Ok(frame) = from_client.recv().await {
                let WsFrame::Binary(frame) = frame else {
                    continue;
                };
                let message = WebSocketMessage::decode(&frame[..]).unwrap();
                let Some(request) = message.request else {
                    continue;
                };
                let response = WebSocketResponseMessage {
                    id: request.id,
                    status: Some(200),
                    body: Some(body.clone()),
                    ..Default::default()
                };
                let message = WebSocketMessage {
                    r#type: Some(Type::Response.into()),
                    response: Some(response),
                    ..Default::default()
                };
                let frame = WsFrame::Binary(message.encode_to_vec());
                if to_client.send(Ok(frame)).await.is_err() {
                    break;
                }
            }
        });
        Ok(WebSocketChannels { outgoing, incoming })
    }
}

async fn linked_store() -> SqliteStore {
    let mut rng = rand::rng();
    let mut store = SqliteStore::open(":memory:", OnNewIdentity::Trust)
        .await
        .unwrap();
    let registration = serde_json::json!({
        "signal_servers": "Production", "device_name": "test",
        "phone_number": phonenumber::parse(None, "+15555550100").unwrap(),
        "uuid": OWN, "pni": OWN_NUMBER,
        "password": "test", "device_id": 2, "registration_id": 1, "pni_registration_id": 2,
        "profile_key": BASE64_STANDARD.encode([0u8; 32]),
    });
    let registration = serde_json::from_str(&registration.to_string()).unwrap();
    store.save_registration_data(&registration).await.unwrap();
    let pair = IdentityKeyPair::generate(&mut rng);
    store.set_aci_identity_key_pair(pair).await.unwrap();
    let pair = IdentityKeyPair::generate(&mut rng);
    store.set_pni_identity_key_pair(pair).await.unwrap();
    let (root, server, own) = (
        KeyPair::generate(&mut rng),
        KeyPair::generate(&mut rng),
        KeyPair::generate(&mut rng),
    );
    let server_certificate =
        ServerCertificate::new(1, server.public_key, &root.private_key, &mut rng).unwrap();
    let certificate = SenderCertificate::new(
        OWN.to_string(),
        None,
        own.public_key,
        DeviceId::new(2).unwrap(),
        Timestamp::from_epoch_millis(4_000_000_000_000),
        server_certificate,
        &server.private_key,
        &mut rng,
    )
    .unwrap();
    store.save_sender_certificate(&certificate).await.unwrap();
    store
}

async fn message_from(sender: Uuid, store: &SqliteStore, content: Content) -> Vec<u8> {
    let mut rng = rand::rng();
    let now = SystemTime::now();
    let mut own_keys = store.aci_protocol_store();
    let identity = own_keys.get_identity_key_pair().await.unwrap();
    let pair = KeyPair::generate(&mut rng);
    let signature = identity
        .private_key()
        .calculate_signature(&pair.public_key.serialize(), &mut rng)
        .unwrap();
    let signed =
        SignedPreKeyRecord::new(1.into(), Timestamp::from_epoch_millis(0), &pair, &signature);
    let kyber =
        KyberPreKeyRecord::generate(kem::KeyType::Kyber1024, 1.into(), identity.private_key())
            .unwrap();
    own_keys
        .save_signed_pre_key(1.into(), &signed)
        .await
        .unwrap();
    own_keys.save_kyber_pre_key(1.into(), &kyber).await.unwrap();
    let bundle = PreKeyBundle::new(
        1,
        DeviceId::new(2).unwrap(),
        None,
        1.into(),
        pair.public_key,
        signature.to_vec(),
        1.into(),
        kyber.public_key().unwrap(),
        kyber.signature().unwrap(),
        *identity.identity_key(),
    )
    .unwrap();

    let own = ProtocolAddress::new(OWN.to_string(), DeviceId::new(2).unwrap());
    let from = ProtocolAddress::new(sender.to_string(), DeviceId::new(1).unwrap());
    let mut keys = InMemSignalProtocolStore::new(identity, 1).unwrap();
    let (sessions, identities) = (&mut keys.session_store, &mut keys.identity_store);
    process_prekey_bundle(&own, sessions, identities, &bundle, now, &mut rng)
        .await
        .unwrap();
    let mut text = content.encode_to_vec();
    text.push(0x80);
    let sealed = message_encrypt(&text, &own, &from, sessions, identities, now, &mut rng)
        .await
        .unwrap();
    let envelope = Envelope {
        r#type: Some(envelope::Type::PrekeyBundle.into()),
        source_service_id: Some(sender.to_string()),
        source_device: Some(1),
        destination_service_id: Some(OWN.to_string()),
        timestamp: Some(1),
        server_timestamp: Some(1),
        content: Some(sealed.serialize().to_vec()),
        ..Default::default()
    };
    envelope.encode_to_vec()
}

async fn manager_on(
    executor: &'static LocalExecutor<'static>,
    store: &SqliteStore,
    server: FakeServer,
) -> Manager<SqliteStore, Registered> {
    transport::set_http_client(Arc::new(server));
    transport::set_task_spawner(Box::new(|task| executor.spawn(task).detach()));
    presage::set_executor(executor);
    Manager::load_registered(store.clone()).await.unwrap()
}

fn known() -> Contact {
    Contact {
        uuid: KNOWN,
        phone_number: None,
        name: "known".into(),
        verified: Default::default(),
        profile_key: vec![],
        expire_timer: 0,
        expire_timer_version: 1,
        inbox_position: 0,
        avatar: None,
    }
}

async fn receive_a_list(executor: &'static LocalExecutor<'static>) {
    let mut store = linked_store().await;
    store.save_contact(&known()).await.unwrap();

    let listed = ContactDetails {
        aci: Some(LISTED.to_string()),
        name: Some("listed".into()),
        ..Default::default()
    };
    let mut contact_list = listed.encode_length_delimited_to_vec();
    encrypt_in_place([3; 16], [4; 64], &mut contact_list);
    let pointer = AttachmentPointer {
        key: Some(vec![4; 64]),
        cdn_number: Some(3),
        attachment_identifier: Some(AttachmentIdentifier::CdnKey("list".into())),
        ..Default::default()
    };
    let contacts = sync_message::Contacts {
        blob: Some(pointer),
        complete: Some(true),
    };
    let sync = SyncMessage {
        contacts: Some(contacts),
        ..Default::default()
    };
    let content = Content {
        sync_message: Some(sync),
        ..Default::default()
    };
    let envelope = message_from(OWN, &store, content).await;

    let server = FakeServer {
        envelopes: vec![envelope],
        contact_list,
    };
    let mut manager = manager_on(executor, &store, server).await;
    let messages = manager.receive_messages().await.unwrap();
    let mut messages = std::pin::pin!(messages);
    assert!(matches!(messages.next().await, Some(Received::Contacts)));

    let mut names: Vec<_> = store
        .contacts()
        .await
        .unwrap()
        .map(|contact| contact.unwrap().name)
        .collect();
    names.sort();
    assert_eq!(names, ["known", "listed"]);
}

fn on_big_stack<F: Future + 'static>(test: fn(&'static LocalExecutor<'static>) -> F) {
    let run = move || {
        let executor: &'static LocalExecutor<'static> = Box::leak(Box::new(LocalExecutor::new()));
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let test = executor.run(test(executor));
                tokio::time::timeout(Duration::from_secs(60), test)
                    .await
                    .unwrap();
            })
    };
    // an unoptimized build needs more than the 2 MiB of a test thread
    let thread = std::thread::Builder::new().stack_size(16 << 20);
    thread.spawn(run).unwrap().join().unwrap();
}

#[test]
fn a_contact_that_is_not_in_the_list_of_the_phone_stays() {
    on_big_stack(receive_a_list);
}

fn unopened(kind: envelope::Type, content: Option<Vec<u8>>) -> Vec<u8> {
    let envelope = Envelope {
        r#type: Some(kind.into()),
        source_service_id: Some(KNOWN.to_string()),
        source_device: Some(1),
        destination_service_id: Some(OWN.to_string()),
        timestamp: Some(2),
        content,
        ..Default::default()
    };
    envelope.encode_to_vec()
}

async fn receive_one_of_each(executor: &'static LocalExecutor<'static>) {
    let store = linked_store().await;
    let message = DataMessage {
        body: Some("hi".into()),
        timestamp: Some(1),
        ..Default::default()
    };
    let content = Content {
        data_message: Some(message),
        ..Default::default()
    };
    let server = FakeServer {
        envelopes: vec![
            message_from(KNOWN, &store, content).await,
            unopened(envelope::Type::Ciphertext, Some(vec![1])),
            unopened(envelope::Type::ServerDeliveryReceipt, None),
            vec![0xff],
        ],
        ..Default::default()
    };
    let mut manager = manager_on(executor, &store, server).await;
    let calls = RefCell::new(vec![]);
    let messages = manager
        .receive_messages_with(
            |ack| {
                ack.ack();
                calls.borrow_mut().push("arrived");
            },
            |opened| {
                let call = opened.map_or("not opened", |()| "handled");
                calls.borrow_mut().push(call);
            },
        )
        .await
        .unwrap();
    let mut messages = std::pin::pin!(messages);
    assert!(calls.borrow().is_empty());

    for item in ["message", "receipt", "queue empty"] {
        let received = match messages.next().await.unwrap() {
            Received::QueueEmpty => "queue empty",
            Received::Contacts => "contacts",
            Received::Content(content) => match content.body {
                ContentBody::DataMessage(_) => "message",
                ContentBody::ReceiptMessage(_) => "receipt",
                _ => "other",
            },
        };
        assert_eq!(received, item);
        calls.borrow_mut().push(item);
    }
    assert!(futures::poll!(messages.next()).is_pending());
    assert_eq!(
        *calls.borrow(),
        [
            ["handled", "arrived", "message"].as_slice(),
            &["handled", "arrived", "not opened"],
            &["handled", "arrived", "receipt"],
            &["handled", "handled", "queue empty"],
            &["handled"],
        ]
        .concat()
    );
}

#[test]
fn each_envelope_is_handled_after_it_arrived() {
    on_big_stack(receive_one_of_each);
}

async fn contact_after_a_message(
    executor: &'static LocalExecutor<'static>,
    store: &SqliteStore,
    in_group: bool,
    timer: u32,
) -> Contact {
    let group = GroupContextV2 {
        master_key: Some(vec![9; 32]),
        revision: Some(0),
        ..Default::default()
    };
    let message = DataMessage {
        timestamp: Some(1),
        profile_key: Some(PROFILE_KEY.to_vec()),
        expire_timer: Some(timer),
        group_v2: in_group.then_some(group),
        ..Default::default()
    };
    let content = Content {
        data_message: Some(message),
        ..Default::default()
    };
    let server = FakeServer {
        envelopes: vec![message_from(KNOWN, store, content).await],
        ..Default::default()
    };
    let mut manager = manager_on(executor, store, server).await;
    let messages = manager.receive_messages().await.unwrap();
    let mut messages = std::pin::pin!(messages);
    assert!(matches!(messages.next().await, Some(Received::Content(_))));

    let contact = loop {
        match store.contact_by_id(&Aci::from(KNOWN).into()).await.unwrap() {
            Some(contact) if !contact.name.is_empty() => break contact,
            _ => tokio::time::sleep(Duration::from_millis(10)).await,
        }
    };
    assert_eq!(contact.name, "newcomer");
    contact
}

async fn receive_from_a_group(executor: &'static LocalExecutor<'static>) {
    let without_a_name = Contact {
        name: String::new(),
        profile_key: PROFILE_KEY.to_vec(),
        expire_timer: 60,
        expire_timer_version: 3,
        ..known()
    };
    for (stored, timer) in [(None, (0, 0)), (Some(without_a_name), (60, 3))] {
        let mut store = linked_store().await;
        if let Some(contact) = stored {
            store.save_contact(&contact).await.unwrap();
            let key = ProfileKey::create(PROFILE_KEY);
            store.upsert_profile_key(&KNOWN, key).await.unwrap();
        }
        let contact = contact_after_a_message(executor, &store, true, 3600).await;
        assert_eq!((contact.expire_timer, contact.expire_timer_version), timer);
    }
}

#[test]
fn a_contact_does_not_get_the_timer_of_a_group() {
    on_big_stack(receive_from_a_group);
}

async fn receive_from_a_group_then_in_private(executor: &'static LocalExecutor<'static>) {
    for timer in [3600, 60] {
        let store = linked_store().await;
        contact_after_a_message(executor, &store, true, 3600).await;
        let contact = contact_after_a_message(executor, &store, false, timer).await;
        assert_eq!(
            (contact.expire_timer, contact.expire_timer_version),
            (timer, 1)
        );
    }
}

#[test]
fn the_first_private_message_after_a_group_brings_its_timer() {
    on_big_stack(receive_from_a_group_then_in_private);
}
