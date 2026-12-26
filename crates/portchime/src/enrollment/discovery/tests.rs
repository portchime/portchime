//! None of these tests reach the network. The typed address uses loopback, for
//! which Bonjour uses its local-only interface.

use std::sync::Mutex;

use super::*;

const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
/// Bonjour notices only after a moment that a program has closed a request.
#[cfg(target_os = "macos")]
const WITHDRAWAL: Duration = Duration::from_millis(500);

/// Chooses digits that no other test uses. Every process on this Mac shares the
/// local-only interface, so this holds one port per number until the process
/// ends. Tests that pair with a real code use the other half of the numbers.
fn number() -> [u8; 3] {
    static HELD: Mutex<Vec<std::net::UdpSocket>> = Mutex::new(Vec::new());
    for next in 0..50 {
        if let Ok(socket) = std::net::UdpSocket::bind((LOOPBACK, 21_700 + next)) {
            HELD.lock().unwrap().push(socket);
            return format!("{next:03}").into_bytes().try_into().unwrap();
        }
    }
    panic!("other tests use every number");
}

fn offer(number: [u8; 3], address: &str) -> Offer {
    let mut id = [0; 16];
    getrandom::fill(&mut id).unwrap();
    Offer {
        listing: Listing {
            number,
            id,
            expiry: 1_900_000_000,
            key: [7; 32],
        },
        address: address.parse().unwrap(),
    }
}

async fn announce(address: IpAddr) -> Announcement {
    let network = Network::with_address(address).unwrap();
    let route = SocketAddr::new(address, 9).to_string();
    loop {
        match Announcement::start(&network, offer(number(), &route)).await {
            Err(Error::Taken) => {}
            started => return started.unwrap(),
        }
    }
}

async fn socket() -> UdpSocket {
    UdpSocket::bind((LOOPBACK, 0)).await.unwrap()
}

#[test]
fn a_record_has_one_layout_for_each_kind_of_address() {
    for (address, length, route) in [
        ("192.168.1.10:258", 67, &[4, 192, 168, 1, 10, 1, 2][..]),
        (
            "[fd00::1]:258",
            79,
            &[6, 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 2],
        ),
    ] {
        let offer = offer(*b"074", address);
        let bytes = offer.encode();
        assert_eq!(bytes.len(), length);
        assert_eq!(bytes[..Listing::LEN], offer.listing.encode());
        assert_eq!(bytes[Listing::LEN..], *route);
        assert_eq!(Offer::decode(&bytes), Some(offer));

        for end in 0..length {
            assert_eq!(Offer::decode(&bytes[..end]), None);
        }
        assert_eq!(Offer::decode(&[&bytes[..], &[0]].concat()), None);
        for (index, value) in [(0, 1), (1, b'1'), (Listing::LEN, 5)] {
            let mut other = bytes.clone();
            other[index] = value;
            assert_eq!(Offer::decode(&other), None);
        }
        // An answer must never be longer than the question.
        assert!(length <= question(*b"074").len());
    }
    for address in [
        "192.168.1.10:0",
        "0.0.0.0:9",
        "224.0.0.251:9",
        "255.255.255.255:9",
        "[::]:9",
        "[ff02::fb]:9",
        "[fe80::1]:9",
        "[::ffff:192.168.1.10]:9",
    ] {
        assert_eq!(Offer::decode(&offer(*b"074", address).encode()), None);
    }
}

#[test]
fn only_a_different_usable_offer_is_a_conflict() {
    let scope = Scope {
        address: "192.168.1.20".parse().unwrap(),
        mask: "255.255.255.0".parse().unwrap(),
    };
    let mut answers = Answers::new(*b"074", scope);
    let host = offer(*b"074", "192.168.1.10:9");
    let ignored = [
        Vec::new(),
        vec![0xff; 9_000],
        offer(*b"075", "192.168.1.10:9").encode(),
        offer(*b"074", "192.168.2.10:9").encode(),
        offer(*b"074", "203.0.113.10:9").encode(),
        offer(*b"074", "[fd00::1]:9").encode(),
    ];
    for record in &ignored {
        answers.add(record);
    }
    assert_eq!(answers.offer, None);
    for _ in 0..3 {
        answers.add(&host.encode());
        for record in &ignored {
            answers.add(record);
        }
    }
    assert_eq!(answers.offer, Some(host));
    assert!(!answers.conflict);

    for other in [
        offer(*b"074", "192.168.1.10:9"),
        Offer {
            address: "192.168.1.11:9".parse().unwrap(),
            ..host
        },
    ] {
        let mut answers = answers;
        answers.add(&other.encode());
        answers.add(&host.encode());
        assert_eq!(answers.offer, Some(host));
        assert!(answers.conflict);
    }

    let scope = Scope {
        address: "fd00:1::1".parse().unwrap(),
        mask: "ffff:ffff:ffff:ffff::".parse().unwrap(),
    };
    assert!(scope.contains("fd00:1::2".parse().unwrap()));
    assert!(!scope.contains("fd00:2::2".parse().unwrap()));
    let any = Scope::any(LOOPBACK);
    assert!(any.contains("203.0.113.10".parse().unwrap()));
    assert!(!any.contains("fd00:1::2".parse().unwrap()));
}

#[tokio::test]
async fn a_host_answers_every_valid_question_and_nothing_else() {
    let mut host = announce(LOOPBACK).await;
    let (address, expected) = (host.address(), host.offer);
    let number = expected.listing.number;
    let serving = tokio::spawn(async move { host.serve().await });

    let stranger = socket().await;
    let valid = question(number);
    let mut other = valid;
    other[3] ^= 1;
    let mut padded = valid;
    padded[Offer::MAX - 1] = 1;
    let long = [&valid[..], &[0]].concat();
    let large = vec![0; 9_000];
    for _ in 0..200 {
        for junk in [&[][..], &valid[..4], &other, &padded, &long, &large] {
            // A full buffer loses packets, as a network would.
            let _ = stranger.send_to(junk, address).await;
        }
        tokio::task::yield_now().await;
    }
    let mut packet = [0; 100];
    let wait = Duration::from_millis(300);
    let answered = tokio::time::timeout(wait, stranger.recv(&mut packet)).await;
    assert!(answered.is_err());
    let length = loop {
        stranger.send_to(&valid, address).await.unwrap();
        if let Ok(received) = tokio::time::timeout(wait, stranger.recv(&mut packet)).await {
            break received.unwrap();
        }
    };
    assert_eq!(packet[..length], expected.encode());

    let asked = tokio::join!(
        ask(LOOPBACK, number, address),
        ask(LOOPBACK, number, address),
        ask(LOOPBACK, number, address),
    );
    assert_eq!(asked, (Ok(expected), Ok(expected), Ok(expected)));
    assert!(!serving.is_finished());
}

#[tokio::test]
async fn a_host_can_use_ipv6() {
    let loopback = IpAddr::from(Ipv6Addr::LOCALHOST);
    let network = match Network::with_address(loopback) {
        // Some containers have no IPv6 address.
        Err(_) if cfg!(target_os = "linux") => return,
        network => network.unwrap(),
    };
    let mut host = announce(loopback).await;
    let (address, expected) = (host.address(), host.offer);
    let number = expected.listing.number;
    tokio::spawn(async move { host.serve().await });
    let (typed, found) = tokio::join!(ask(loopback, number, address), find(&network, number));
    assert_eq!(typed, Ok(expected));
    let searched = if cfg!(target_os = "macos") {
        Ok(expected)
    } else {
        Err(Error::Unsupported)
    };
    assert_eq!(found, searched);
}

#[tokio::test]
async fn a_typed_address_can_lose_questions_and_reveal_a_conflict() {
    // Answers only the third question, as if the network had lost two. This host
    // also knows itself by a different address than the one that was typed.
    let slow = async {
        let host = socket().await;
        let expected = offer(*b"074", "192.168.1.10:9");
        let answers = async {
            let mut packet = [0; Offer::MAX + 1];
            let mut asked = 0;
            loop {
                let (length, from) = host.recv_from(&mut packet).await.unwrap();
                assert_eq!(packet[..length], question(*b"074"));
                asked += 1;
                if asked >= 3 {
                    host.send_to(&expected.encode(), from).await.unwrap();
                }
            }
        };
        tokio::select! {
            found = ask(LOOPBACK, *b"074", host.local_addr().unwrap()) => {
                let address = "127.0.0.1:9".parse().unwrap();
                assert_eq!(found, Ok(Offer { address, ..expected }));
            }
            () = answers => {}
        }
    };
    let twice = async {
        let host = socket().await;
        let answers = async {
            let mut packet = [0; Offer::MAX + 1];
            loop {
                let (_, from) = host.recv_from(&mut packet).await.unwrap();
                let answer = offer(*b"074", "127.0.0.1:9").encode();
                host.send_to(&answer, from).await.unwrap();
            }
        };
        tokio::select! {
            found = ask(LOOPBACK, *b"074", host.local_addr().unwrap()) => {
                assert_eq!(found, Err(Error::Conflict));
            }
            () = answers => {}
        }
    };
    // Sends nothing but packets that an attacker could also send.
    let noisy = async {
        let host = socket().await;
        let answers = async {
            let mut packet = [0; Offer::MAX + 1];
            let (_, from) = host.recv_from(&mut packet).await.unwrap();
            let other = offer(*b"075", "127.0.0.1:9").encode();
            loop {
                for junk in [&[][..], &packet, &other] {
                    let _ = host.send_to(junk, from).await;
                }
                tokio::task::yield_now().await;
            }
        };
        let started = Instant::now();
        tokio::select! {
            found = ask(LOOPBACK, *b"074", host.local_addr().unwrap()) => {
                assert_eq!(found, Err(Error::NotFound));
            }
            () = answers => {}
        }
        assert!(started.elapsed() < PATIENCE * 2);
    };
    let unused = async {
        let address = socket().await.local_addr().unwrap();
        assert_eq!(ask(LOOPBACK, *b"074", address).await, Err(Error::NotFound));
    };
    tokio::join!(slow, twice, noisy, unused);
}

#[tokio::test]
async fn an_address_must_match_the_chosen_network() {
    for (bind, address) in [
        ("127.0.0.1", "127.0.0.1:0"),
        ("127.0.0.1", "0.0.0.0:9"),
        ("127.0.0.1", "192.168.1.10:9"),
        ("192.168.1.20", "127.0.0.1:9"),
        ("127.0.0.1", "[::1]:9"),
        ("::1", "[fe80::1%1]:9"),
        ("::", "[fe80::1]:9"),
        // This device does not have the address to send from.
        ("192.0.2.1", "192.0.2.2:9"),
    ] {
        assert_eq!(
            ask(bind.parse().unwrap(), *b"074", address.parse().unwrap()).await,
            Err(Error::Network),
            "{bind} {address}"
        );
    }
    let network = Network::with_address(LOOPBACK).unwrap();
    for address in ["127.0.0.2:9", "0.0.0.0:9", "127.0.0.1:0"] {
        assert_eq!(
            Announcement::start(&network, offer(*b"074", address))
                .await
                .err(),
            Some(Error::Network)
        );
    }
}

#[test]
fn each_suitable_interface_is_listed_once() {
    let networks = Network::available().unwrap();
    for (index, network) in networks.iter().enumerate() {
        assert!(!network.address.is_loopback());
        assert!(networks[..index].iter().all(|n| n.name != network.name));
        assert_eq!(
            Network::with_address(network.address).unwrap().address,
            network.address
        );
        #[cfg(target_os = "macos")]
        {
            let (interface, scope) = network.bonjour.unwrap();
            assert!(!matches!(interface, 0 | bonjour::LOCAL_ONLY));
            assert!(scope.contains(network.address));
        }
    }
    let loopback = Network::with_address(LOOPBACK).unwrap();
    assert_eq!(loopback.address, LOOPBACK);
    #[cfg(target_os = "macos")]
    assert_eq!(loopback.bonjour.unwrap().0, bonjour::LOCAL_ONLY);
    for unassigned in ["192.0.2.1", "0.0.0.0", "2001:db8::1"] {
        assert_eq!(
            Network::with_address(unassigned.parse().unwrap()),
            Err(Error::Network)
        );
    }
}

#[test]
fn an_unassigned_address_is_listed_only_without_a_better_one() {
    let loopback = Network::with_address(LOOPBACK).unwrap();
    let listed = |addresses: &[&str]| {
        let mut networks: Vec<_> = addresses
            .iter()
            .map(|address| Network {
                address: address.parse().unwrap(),
                ..loopback.clone()
            })
            .collect();
        Network::prefer_assigned(&mut networks);
        networks
            .iter()
            .map(|network| network.address.to_string())
            .collect::<Vec<_>>()
    };
    let (usb, wifi, v6) = ("169.254.7.7", "192.168.1.10", "fd00::1");
    assert_eq!(listed(&[usb, wifi, v6]), [wifi, v6]);
    assert_eq!(listed(&[usb, v6]), [v6]);
    // Two Macs that share only a cable have no other choice.
    assert_eq!(listed(&[usb]), [usb]);
}

/// The caller can move these to another thread of its runtime.
#[test]
fn a_search_and_an_announcement_can_change_threads() {
    fn send<T: Send>(_: impl FnOnce(&'static Network, &'static mut Announcement) -> T) {}
    send(|network, _| find(network, *b"074"));
    send(|_, _| ask(LOOPBACK, *b"074", "127.0.0.1:9".parse().unwrap()));
    send(|network, _| Announcement::start(network, offer(*b"074", "127.0.0.1:9")));
    send(|_, announcement| announcement.serve());
}

#[cfg(not(target_os = "macos"))]
#[tokio::test]
async fn only_macos_can_search() {
    let network = Network::with_address(LOOPBACK).unwrap();
    assert_eq!(find(&network, *b"074").await, Err(Error::Unsupported));
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn bonjour_finds_an_offer_until_it_is_withdrawn() {
    let network = Network::with_address(LOOPBACK).unwrap();
    let host = announce(LOOPBACK).await;
    let number = host.offer.listing.number;
    // The host does not have to do anything for this.
    assert_eq!(find(&network, number).await, Ok(host.offer));

    let same = Announcement::start(&network, offer(number, "127.0.0.1:9"));
    assert_eq!(same.await.err(), Some(Error::Taken));
    assert_eq!(find(&network, number).await, Ok(host.offer));

    drop(host);
    sleep(WITHDRAWAL).await;
    assert_eq!(find(&network, number).await, Err(Error::NotFound));
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn a_lost_registration_does_not_end_an_announcement() {
    let network = Network::with_address(LOOPBACK).unwrap();
    let mut host = announce(LOOPBACK).await;
    let (address, expected) = (host.address(), host.offer);
    let number = expected.listing.number;

    // Another device can also end a registration, by answering for the name. Let
    // the other host here keep the name for a while.
    let registration = host.registration.as_ref().unwrap();
    registration.request.as_ref().unwrap().disconnect();
    let other = loop {
        match Announcement::start(&network, offer(number, "127.0.0.1:9")).await {
            // Bonjour has not noticed yet.
            Err(Error::Taken) => sleep(Duration::from_millis(10)).await,
            other => break other.unwrap(),
        }
    };
    let serving = tokio::spawn(async move { host.serve().await });
    let (typed, found) = tokio::join!(ask(LOOPBACK, number, address), find(&network, number));
    assert_eq!(typed, Ok(expected));
    assert_eq!(found, Ok(other.offer));

    drop(other);
    sleep(WITHDRAWAL).await;
    assert_eq!(find(&network, number).await, Ok(expected));
    assert!(!serving.is_finished());
}
