//! Emulator instrumentation only. Both peers and the disposable service use loopback.

use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use iroh::SecretKey;
use jni::JNIEnv;
use jni::objects::JObject;
use portchime::forward::{Listener, Open, Service, forward};
use portchime::transport::{Endpoint, Route};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

pub fn check(mut env: JNIEnv<'_>, application: JObject<'_>) {
    let result = std::panic::catch_unwind(|| {
        let installed = super::APPLICATION.get().expect("missing application");
        let context = ndk_context::android_context();
        assert_eq!(
            context.vm(),
            env.get_java_vm().unwrap().get_java_vm_pointer().cast()
        );
        assert_eq!(context.context(), installed.as_raw().cast());
        assert!(env.is_same_object(installed, &application).unwrap());

        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                tokio::time::timeout(Duration::from_secs(20), round_trip())
                    .await
                    .unwrap();
            });
    });
    if result.is_err() {
        let _ = env.throw_new("java/lang/AssertionError", "Android network probe failed");
    }
}

async fn round_trip() {
    let local = (Ipv4Addr::LOCALHOST, 0);
    let mac = SecretKey::generate();
    let phone = SecretKey::generate();
    let (mac_id, phone_id) = (mac.public(), phone.public());
    let route = Route::Direct(local.into());
    let host = Endpoint::bind(mac, phone_id, route.clone()).await.unwrap();
    let client = Endpoint::bind(phone, mac_id, route).await.unwrap();
    let (outbound, inbound) = tokio::join!(client.connect(host.address()), host.accept());
    let connection = outbound.unwrap();
    let target = TcpListener::bind(local).await.unwrap();
    let catalog = format!("services:\n  probe: \"{}\"\n", target.local_addr().unwrap());
    let selector = Open {
        service: [1; 16],
        grant: [2; 16],
    };
    let service = Arc::new(Service::new(phone_id, selector, &catalog).unwrap());
    let listener = Listener::bind(local.into()).unwrap();
    let mut app = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let socket = listener.accept().await.unwrap();
    tokio::select! {
        result = service.serve(inbound.unwrap()) => panic!("service stopped: {result:?}"),
        result = forward(&connection, mac_id, selector, socket) => panic!("forward stopped: {result:?}"),
        () = async {
            app.write_all(b"ping").await.unwrap();
            let (mut server, _) = target.accept().await.unwrap();
            let mut buf = [0; 4];
            server.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"ping");
            server.write_all(b"pong").await.unwrap();
            app.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"pong");
        } => (),
    }
    tokio::join!(host.close(), client.close());
}
