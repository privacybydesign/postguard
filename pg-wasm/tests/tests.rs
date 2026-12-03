use futures::io::Cursor;
use js_sys::Uint8Array;

use pg_core::client::{Sealer, Unsealer, VerificationResult};
use pg_core::consts::SYMMETRIC_CRYPTO_DEFAULT_CHUNK;
use pg_core::test::TestSetup;
use pg_wasm::SealOptions;
use pg_wasm::{js_seal, js_stream_seal, MemoryUnsealer, StreamUnsealer};

use wasm_bindgen::prelude::*;
use wasm_bindgen::JsCast;
use wasm_bindgen_test::*;

#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(js_namespace = console)]
    fn log(a: &str);
}

#[allow(unused)]
mod helpers;

use helpers::*;

wasm_bindgen_test::wasm_bindgen_test_configure!(run_in_browser);

const LENGTHS: &[u32] = &[
    1,
    512,
    SYMMETRIC_CRYPTO_DEFAULT_CHUNK - 3,
    SYMMETRIC_CRYPTO_DEFAULT_CHUNK,
    SYMMETRIC_CRYPTO_DEFAULT_CHUNK + 3,
    3 * SYMMETRIC_CRYPTO_DEFAULT_CHUNK,
    3 * SYMMETRIC_CRYPTO_DEFAULT_CHUNK + 16,
    3 * SYMMETRIC_CRYPTO_DEFAULT_CHUNK - 17,
    1024 * 1024,
    16 * 1024 * 1024,
];

mod mem {
    use super::*;

    async fn test_rust_to_rust(len: usize) {
        use pg_core::client::rust::{SealerMemoryConfig as SC, UnsealerMemoryConfig as UC};

        let mut rng = rand::thread_rng();
        let setup = TestSetup::new(&mut rng);

        let usk = &setup.usks[2];
        let signing_key = &setup.signing_keys[0];
        let vk = setup.ibs_pk;

        let plain = rand_vec(len);

        let window = web_sys::window().expect("no window");
        let performance = window.performance().expect("no performance");
        let t0 = performance.now();

        let ct = Sealer::<_, SC>::new(&setup.ibe_pk, &setup.policy, signing_key, &mut rng)
            .unwrap()
            .seal(&plain)
            .unwrap();

        let unsealer = Unsealer::<_, UC>::new(&ct, &vk).unwrap();
        let (plain2, pol) = unsealer.unseal("Bob", usk).unwrap();

        let t = performance.now() - t0;
        log(&format!(
            "[rust/mem]: seal/unseal message of length {len} took {t:.1} ms"
        ));

        assert_eq!(&plain, &plain2);
        assert_eq!(&pol.public, &signing_key.policy);
        assert_eq!(pol.private, None);
    }

    async fn test_web_to_web(len: usize) {
        let mut rng = rand::thread_rng();
        let setup = TestSetup::new(&mut rng);

        let options = SealOptions {
            policy: setup.policy.clone(),
            pub_sign_key: setup.signing_keys[0].clone(),
            priv_sign_key: Some(setup.signing_keys[1].clone()),
        };

        let js_options = serde_wasm_bindgen::to_value(&options).unwrap();

        let mpk = serde_wasm_bindgen::to_value(&setup.ibe_pk).unwrap();
        let usk = serde_wasm_bindgen::to_value(&setup.usks[2]).unwrap();
        let vk = serde_wasm_bindgen::to_value(&setup.ibs_pk).unwrap();

        let plain = rand_vec(len);
        let js_plain = Uint8Array::from(&plain[..]);

        let window = web_sys::window().expect("no window");
        let performance = window.performance().expect("no performance");

        let t0 = performance.now();

        let unsealer_input = js_seal(mpk.clone(), js_options.into(), js_plain)
            .await
            .unwrap();

        let unsealer = MemoryUnsealer::new(unsealer_input.into(), vk)
            .await
            .unwrap();
        let res = unsealer.unseal("Bob".to_string(), usk).await.unwrap();

        let t = performance.now() - t0;
        log(&format!(
            "[web/mem]: seal/unseal message of length {len} took {t:.1} ms"
        ));

        let verified: VerificationResult = serde_wasm_bindgen::from_value(res.get(1)).unwrap();

        assert_eq!(
            &plain,
            &res.get(0).dyn_into::<Uint8Array>().unwrap().to_vec()
        );
        assert_eq!(&verified.public, &setup.signing_keys[0].policy);
        assert_eq!(verified.private, Some(setup.signing_keys[1].policy.clone()));
    }

    async fn test_web_to_rust(len: usize) {
        use pg_core::client::rust::UnsealerMemoryConfig as UC;

        let mut rng = rand::thread_rng();
        let setup = TestSetup::new(&mut rng);

        // Seal inputs (Web).
        let mpk = serde_wasm_bindgen::to_value(&setup.ibe_pk).unwrap();
        let options = SealOptions {
            policy: setup.policy.clone(),
            pub_sign_key: setup.signing_keys[0].clone(),
            priv_sign_key: Some(setup.signing_keys[1].clone()),
        };

        let js_options = serde_wasm_bindgen::to_value(&options).unwrap();

        // Unseal inputs (Rust).
        let usk = &setup.usks[2];
        let vk = setup.ibs_pk;

        let plain = rand_vec(len);
        let js_plain = Uint8Array::from(&plain[..]);

        let ct = js_seal(mpk.clone(), js_options.into(), js_plain)
            .await
            .unwrap();

        let unsealer = Unsealer::<_, UC>::new(&ct.to_vec(), &vk).unwrap();
        let (plain2, verified) = unsealer.unseal("Bob", usk).unwrap();

        assert_eq!(&plain, &plain2.to_vec());
        assert_eq!(&verified.public, &setup.signing_keys[0].policy);
        assert_eq!(verified.private, Some(setup.signing_keys[1].policy.clone()));
    }

    async fn test_rust_to_web(len: usize) {
        use pg_core::client::rust::SealerMemoryConfig as SC;

        let mut rng = rand::thread_rng();
        let setup = TestSetup::new(&mut rng);

        // Sealer inputs (rust).
        let pub_signing_key = &setup.signing_keys[0];
        let priv_sign_key = &setup.signing_keys[1];

        // Unsealer inputs (web).
        let usk = serde_wasm_bindgen::to_value(&setup.usks[2]).unwrap();
        let vk = serde_wasm_bindgen::to_value(&setup.ibs_pk).unwrap();

        let plain = rand_vec(len);

        let ct = Sealer::<_, SC>::new(&setup.ibe_pk, &setup.policy, pub_signing_key, &mut rng)
            .unwrap()
            .with_priv_signing_key(priv_sign_key.clone())
            .seal(&plain)
            .unwrap();

        let js_ct = Uint8Array::from(&ct[..]);

        let unsealer = MemoryUnsealer::new(js_ct, vk).await.unwrap();
        let res = unsealer.unseal("Bob".to_string(), usk).await.unwrap();
        let verified: VerificationResult = serde_wasm_bindgen::from_value(res.get(1)).unwrap();

        assert_eq!(
            &plain,
            &res.get(0).dyn_into::<Uint8Array>().unwrap().to_vec()
        );
        assert_eq!(&verified.public, &setup.signing_keys[0].policy);
        assert_eq!(verified.private, Some(setup.signing_keys[1].policy.clone()));
    }

    #[wasm_bindgen_test]
    async fn test_seal_unseal_rust() {
        for l in LENGTHS {
            test_rust_to_rust(*l as usize).await;
        }
    }

    #[wasm_bindgen_test]
    async fn test_seal_unseal_web() {
        for l in LENGTHS {
            test_web_to_web(*l as usize).await;
        }
    }

    #[wasm_bindgen_test]
    async fn test_seal_unseal_web_to_rust() {
        for l in LENGTHS {
            test_web_to_rust(*l as usize).await;
        }
    }

    #[wasm_bindgen_test]
    async fn test_seal_unseal_rust_to_web() {
        for l in LENGTHS {
            test_rust_to_web(*l as usize).await;
        }
    }
}

mod stream {
    use super::*;

    async fn test_rust_to_rust(len: usize) {
        use pg_core::client::rust::stream::{SealerStreamConfig as SC, UnsealerStreamConfig as UC};

        let mut rng = rand::thread_rng();
        let setup = TestSetup::new(&mut rng);

        let usk = &setup.usks[2];
        let signing_key = &setup.signing_keys[0];
        let vk = setup.ibs_pk;

        let plain = rand_vec(len);

        let mut a = Cursor::new(&plain);
        let mut b = Vec::new();

        let window = web_sys::window().expect("no window");
        let performance = window.performance().expect("no performance");
        let t0 = performance.now();

        Sealer::<_, SC>::new(&setup.ibe_pk, &setup.policy, signing_key, &mut rng)
            .unwrap()
            .seal(&mut a, &mut b)
            .await
            .unwrap();

        let mut c = Cursor::new(&b);
        let unsealer = Unsealer::<_, UC>::new(&mut c, &vk).await.unwrap();

        let mut plain2 = Vec::new();
        let pol = unsealer.unseal("Bob", usk, &mut plain2).await.unwrap();

        let t = performance.now() - t0;
        log(&format!(
            "[rust/stream]: seal/unseal message of length {len} took {t:.1} ms"
        ));

        assert_eq!(&plain, &plain2);
        assert_eq!(&pol.public, &signing_key.policy);
        assert_eq!(pol.private, None);
    }

    async fn test_web_to_web(len: usize) {
        let mut rng = rand::thread_rng();
        let setup = TestSetup::new(&mut rng);

        let options = SealOptions {
            policy: setup.policy.clone(),
            pub_sign_key: setup.signing_keys[0].clone(),
            priv_sign_key: Some(setup.signing_keys[1].clone()),
        };

        let js_options = serde_wasm_bindgen::to_value(&options).unwrap();

        let mpk = serde_wasm_bindgen::to_value(&setup.ibe_pk).unwrap();
        let usk = serde_wasm_bindgen::to_value(&setup.usks[2]).unwrap();
        let vk = serde_wasm_bindgen::to_value(&setup.ibs_pk).unwrap();

        let plain = rand_vec(len);
        let js_plain = Uint8Array::from(&plain[..]);

        let sealer_input = new_readable_stream_from_array(vec![js_plain.into()].into_boxed_slice());
        let sealer_output = new_recording_writable_stream();

        let window = web_sys::window().expect("no window");
        let performance = window.performance().expect("no performance");

        let t0 = performance.now();

        js_stream_seal(
            mpk.clone(),
            js_options.into(),
            sealer_input,
            sealer_output.stream(),
        )
        .await
        .unwrap();

        let unsealer_input =
            new_readable_stream_from_array(sealer_output.written().to_vec().into_boxed_slice());
        let unsealer_output = new_recording_writable_stream();

        let unsealer = StreamUnsealer::new(unsealer_input, vk).await.unwrap();

        let res = unsealer
            .unseal("Bob".to_string(), usk, unsealer_output.stream())
            .await
            .unwrap();

        let t = performance.now() - t0;
        log(&format!(
            "[web/stream]: seal/unseal message of length {len} took {t:.1} ms"
        ));

        let res: VerificationResult = serde_wasm_bindgen::from_value(res).unwrap();

        let plain2: Vec<u8> = unsealer_output
            .written()
            .iter()
            .flat_map(|chunk| chunk.dyn_ref::<Uint8Array>().unwrap().to_vec())
            .collect();

        assert_eq!(&plain, &plain2);
        assert_eq!(&res.public, &setup.signing_keys[0].policy);
        assert_eq!(res.private, Some(setup.signing_keys[1].policy.clone()));
    }

    async fn test_web_to_rust(len: usize) {
        use pg_core::client::rust::stream::UnsealerStreamConfig as UC;

        let mut rng = rand::thread_rng();
        let setup = TestSetup::new(&mut rng);

        // Seal inputs (Web).
        let mpk = serde_wasm_bindgen::to_value(&setup.ibe_pk).unwrap();
        let options = SealOptions {
            policy: setup.policy.clone(),
            pub_sign_key: setup.signing_keys[0].clone(),
            priv_sign_key: None,
        };

        let js_options = serde_wasm_bindgen::to_value(&options).unwrap();

        // Unseal inputs (Rust).
        let usk = &setup.usks[2];
        let vk = setup.ibs_pk;

        let plain = rand_vec(len);
        let js_plain = Uint8Array::from(&plain[..]);

        let sealer_input = new_readable_stream_from_array(vec![js_plain.into()].into_boxed_slice());
        let sealer_output = new_recording_writable_stream();

        js_stream_seal(
            mpk.clone(),
            js_options.into(),
            sealer_input,
            sealer_output.stream(),
        )
        .await
        .unwrap();

        let unsealer_input: Vec<u8> = sealer_output
            .written()
            .iter()
            .flat_map(|chunk| chunk.dyn_ref::<Uint8Array>().unwrap().to_vec())
            .collect();

        let mut tmp = Cursor::new(&unsealer_input);
        let unsealer = Unsealer::<_, UC>::new(&mut tmp, &vk).await.unwrap();

        let mut plain2 = Vec::new();
        unsealer.unseal("Bob", usk, &mut plain2).await.unwrap();

        assert_eq!(&plain, &plain2);
    }

    async fn test_rust_to_web(len: usize) {
        use pg_core::client::rust::stream::SealerStreamConfig as SC;

        let mut rng = rand::thread_rng();
        let setup = TestSetup::new(&mut rng);

        // Sealer inputs (rust).
        let signing_key = &setup.signing_keys[0];

        // Unsealer inputs (web).
        let usk = serde_wasm_bindgen::to_value(&setup.usks[2]).unwrap();
        let vk = serde_wasm_bindgen::to_value(&setup.ibs_pk).unwrap();

        let plain = rand_vec(len);
        let mut a = Cursor::new(&plain);
        let mut b = Vec::new();

        Sealer::<_, SC>::new(&setup.ibe_pk, &setup.policy, &signing_key, &mut rng)
            .unwrap()
            .seal(&mut a, &mut b)
            .await
            .unwrap();

        let unsealer_input = new_readable_stream_from_array(
            vec![Uint8Array::from(&b[..]).dyn_into().unwrap()].into_boxed_slice(),
        );
        let unsealer_output = new_recording_writable_stream();

        let unsealer = StreamUnsealer::new(unsealer_input, vk).await.unwrap();

        unsealer
            .unseal("Bob".to_string(), usk, unsealer_output.stream())
            .await
            .unwrap();

        let plain2: Vec<u8> = unsealer_output
            .written()
            .iter()
            .flat_map(|chunk| chunk.dyn_ref::<Uint8Array>().unwrap().to_vec())
            .collect();

        assert_eq!(&plain, &plain2);
    }

    #[wasm_bindgen_test]
    async fn test_seal_unseal_rust() {
        for l in LENGTHS {
            test_rust_to_rust(*l as usize).await;
        }
    }

    #[wasm_bindgen_test]
    async fn test_seal_unseal_web() {
        for l in LENGTHS {
            test_web_to_web(*l as usize).await;
        }
    }

    #[wasm_bindgen_test]
    async fn test_seal_unseal_web_to_rust() {
        for l in LENGTHS {
            test_web_to_rust(*l as usize).await;
        }
    }

    #[wasm_bindgen_test]
    async fn test_seal_unseal_rust_to_web() {
        for l in LENGTHS {
            test_rust_to_web(*l as usize).await;
        }
    }
}

/// `h_sig_ext` — the header signature together with the sender's public signing
/// policy — travels outside the AEAD, so anyone who intercepts a container can
/// replace it with a signature over the same header bytes made with a signing
/// key the PKG hands to whoever authenticates. What stops the swap is the copy
/// of the public signing policy the sealer writes inside the AEAD. These tests
/// drive that check through the exported readers, which is where a JS caller
/// meets `claimed_sender()`, and through pg-core's web readers, which report
/// the check that refused as `Error::SenderMismatch`.
mod swapped_header_signature {
    use super::*;

    use pg_core::artifacts::SigningKeyExt;
    use pg_core::client::web::stream::StreamUnsealerConfig as WebStreamUC;
    use pg_core::client::web::UnsealerMemoryConfig as WebUC;
    use pg_core::consts::{PREAMBLE_SIZE, PRELUDE_SIZE, SIG_SIZE_SIZE, VERSION_SIZE};
    use pg_core::error::Error;
    use pg_core::ibs::gg::Signer;
    use pg_core::identity::Policy;
    use wasm_streams::{ReadableStream, WritableStream};

    /// Splits a sealed container into the header bytes, the header signature
    /// block and everything after it.
    fn split_container(sealed: &[u8]) -> (&[u8], &[u8], &[u8]) {
        let header_len = u32::from_be_bytes(
            sealed[PRELUDE_SIZE + VERSION_SIZE..PREAMBLE_SIZE]
                .try_into()
                .unwrap(),
        ) as usize;
        let sig_len_at = PREAMBLE_SIZE + header_len;
        let sig_len = u32::from_be_bytes(
            sealed[sig_len_at..sig_len_at + SIG_SIZE_SIZE]
                .try_into()
                .unwrap(),
        ) as usize;
        let sig_at = sig_len_at + SIG_SIZE_SIZE;

        (
            &sealed[PREAMBLE_SIZE..sig_len_at],
            &sealed[sig_at..sig_at + sig_len],
            &sealed[sig_at + sig_len..],
        )
    }

    /// Rebuilds `sealed` with the header signature block replaced by one made
    /// over the same header bytes with `attacker`'s key, carrying `attacker`'s
    /// policy. Preamble, header and ciphertext stay byte for byte.
    ///
    /// pg-core's `SignatureExt` is crate-private, but bincode encodes struct
    /// fields positionally and adds no framing, so the block is the encoded
    /// signature followed by the encoded policy.
    fn swap_header_signature(sealed: &[u8], attacker: &SigningKeyExt) -> Vec<u8> {
        let mut rng = rand::thread_rng();
        let (header_bytes, _, rest) = split_container(sealed);

        let sig = Signer::default()
            .chain(header_bytes)
            .sign(&attacker.key.0, &mut rng);

        let mut block = pg_core::bincode_compat::serialize(&sig).unwrap();
        block.extend_from_slice(&pg_core::bincode_compat::serialize(&attacker.policy).unwrap());

        let mut out = sealed[..PREAMBLE_SIZE + header_bytes.len()].to_vec();
        out.extend_from_slice(&(block.len() as u32).to_be_bytes());
        out.extend_from_slice(&block);
        out.extend_from_slice(rest);

        out
    }

    /// The message of the JS `Error` an export rejected with.
    fn js_error_message(err: &JsValue) -> String {
        err.dyn_ref::<js_sys::Error>()
            .expect("the exports reject with a JS Error")
            .message()
            .into()
    }

    fn seal_options(setup: &TestSetup) -> SealOptions {
        SealOptions {
            policy: setup.policy.clone(),
            pub_sign_key: setup.signing_keys[0].clone(),
            priv_sign_key: Some(setup.signing_keys[1].clone()),
        }
    }

    #[wasm_bindgen_test]
    async fn test_mem_unseal_rejects_swapped_header_signature() {
        let mut rng = rand::thread_rng();
        let setup = TestSetup::new(&mut rng);

        let mpk = serde_wasm_bindgen::to_value(&setup.ibe_pk).unwrap();
        let usk = serde_wasm_bindgen::to_value(&setup.usks[2]).unwrap();
        let vk = serde_wasm_bindgen::to_value(&setup.ibs_pk).unwrap();
        let js_options = serde_wasm_bindgen::to_value(&seal_options(&setup)).unwrap();

        let ct = js_seal(mpk, js_options.into(), Uint8Array::from(&rand_vec(512)[..]))
            .await
            .unwrap();

        // Charlie's name-only key — a key the PKG hands to whoever authenticates
        // as Charlie, which is what makes the swap cheap.
        let swapped = swap_header_signature(&ct.to_vec(), &setup.signing_keys[4]);

        let unsealer = MemoryUnsealer::new(Uint8Array::from(&swapped[..]), vk)
            .await
            .expect("the swapped header signature still verifies — that is the attack");

        let claimed: Policy = serde_wasm_bindgen::from_value(unsealer.claimed_sender().unwrap())
            .expect("claimed_sender() returns a policy");
        assert_eq!(
            claimed, setup.policies[4],
            "the container now claims the attacker as public sender"
        );

        let err = unsealer
            .unseal("Bob".to_string(), usk)
            .await
            .expect_err("a swapped header signature must not unseal");
        assert_eq!(js_error_message(&err), Error::SenderMismatch.to_string());

        let web = Unsealer::<_, WebUC>::new(&Uint8Array::from(&swapped[..]), &setup.ibs_pk)
            .expect("the swapped header signature still verifies — that is the attack");
        match web.unseal("Bob", &setup.usks[2]).await {
            Err(Error::SenderMismatch) => {}
            other => panic!("expected SenderMismatch, got {other:?}"),
        }
    }

    #[wasm_bindgen_test]
    async fn test_stream_unseal_rejects_swapped_header_signature() {
        let mut rng = rand::thread_rng();
        let setup = TestSetup::new(&mut rng);

        let mpk = serde_wasm_bindgen::to_value(&setup.ibe_pk).unwrap();
        let usk = serde_wasm_bindgen::to_value(&setup.usks[2]).unwrap();
        let vk = serde_wasm_bindgen::to_value(&setup.ibs_pk).unwrap();
        let js_options = serde_wasm_bindgen::to_value(&seal_options(&setup)).unwrap();

        let plain = Uint8Array::from(&rand_vec(512)[..]);
        let sealer_input = new_readable_stream_from_array(vec![plain.into()].into_boxed_slice());
        let sealer_output = new_recording_writable_stream();

        js_stream_seal(mpk, js_options.into(), sealer_input, sealer_output.stream())
            .await
            .unwrap();

        let ct: Vec<u8> = sealer_output
            .written()
            .iter()
            .flat_map(|chunk| chunk.dyn_ref::<Uint8Array>().unwrap().to_vec())
            .collect();

        let swapped = swap_header_signature(&ct, &setup.signing_keys[4]);

        let unsealer_input = new_readable_stream_from_array(
            vec![Uint8Array::from(&swapped[..]).dyn_into().unwrap()].into_boxed_slice(),
        );
        let unsealer_output = new_recording_writable_stream();

        let unsealer = StreamUnsealer::new(unsealer_input, vk)
            .await
            .expect("the swapped header signature still verifies — that is the attack");

        let claimed: Policy = serde_wasm_bindgen::from_value(unsealer.claimed_sender().unwrap())
            .expect("claimed_sender() returns a policy");
        assert_eq!(
            claimed, setup.policies[4],
            "the container now claims the attacker as public sender"
        );

        let err = unsealer
            .unseal("Bob".to_string(), usk, unsealer_output.stream())
            .await
            .expect_err("a swapped header signature must not unseal");
        assert_eq!(js_error_message(&err), Error::SenderMismatch.to_string());

        let web_input = ReadableStream::from_raw(new_readable_stream_from_array(
            vec![Uint8Array::from(&swapped[..]).dyn_into().unwrap()].into_boxed_slice(),
        ))
        .into_stream();
        let web_output = new_recording_writable_stream();
        let mut web = Unsealer::<_, WebStreamUC>::new(web_input, &setup.ibs_pk)
            .await
            .expect("the swapped header signature still verifies — that is the attack");
        match web
            .unseal(
                "Bob",
                &setup.usks[2],
                WritableStream::from_raw(web_output.stream()).into_sink(),
            )
            .await
        {
            Err(Error::SenderMismatch) => {}
            other => panic!("expected SenderMismatch, got {other:?}"),
        }
    }
}

/// Containers sealed by the published `@e4a/pg-wasm@0.6.1` carry no copy of the
/// public signing policy inside the AEAD. The web reader must still open them:
/// absence means an older sealer, not a stripped field, because stripping it
/// takes the AEAD key the attacker does not have.
///
/// Same fixtures `pg-core/tests/wire_format.rs` pins, read through the web
/// reader — a separate implementation of the same format.
mod legacy_containers {
    use super::*;

    use js_sys::{Reflect, JSON};

    const MEM: &[u8] = include_bytes!("../../pg-core/testdata/wire-format-v3/mem.bin");
    const STREAM: &[u8] = include_bytes!("../../pg-core/testdata/wire-format-v3/stream.bin");
    const VK: &str = include_str!("../../pg-core/testdata/wire-format-v3/vk.json");
    const USK: &str = include_str!("../../pg-core/testdata/wire-format-v3/usk.json");

    // `meta.json`'s recipientId, and its plaintextB64 decoded.
    const RECIPIENT: &str = "phd-holder";
    const PLAIN: &[u8] =
        b"postguard-e2e crypto-compat fixture: old ciphertexts must decrypt forever";

    fn field(json: &str, name: &str) -> JsValue {
        Reflect::get(&JSON::parse(json).unwrap(), &name.into()).unwrap()
    }

    #[wasm_bindgen_test]
    async fn test_mem_unseals_a_container_without_the_appended_policy() {
        let unsealer = MemoryUnsealer::new(Uint8Array::from(MEM), field(VK, "publicKey"))
            .await
            .expect("parse the golden in-memory container");

        let res = unsealer
            .unseal(RECIPIENT.to_string(), field(USK, "key"))
            .await
            .expect("unseal the golden in-memory container");

        assert_eq!(
            &res.get(0).dyn_into::<Uint8Array>().unwrap().to_vec(),
            PLAIN
        );
    }

    #[wasm_bindgen_test]
    async fn test_stream_unseals_a_container_without_the_appended_policy() {
        let unsealer_input = new_readable_stream_from_array(
            vec![Uint8Array::from(STREAM).dyn_into().unwrap()].into_boxed_slice(),
        );
        let unsealer_output = new_recording_writable_stream();

        let unsealer = StreamUnsealer::new(unsealer_input, field(VK, "publicKey"))
            .await
            .expect("parse the golden streaming container");

        unsealer
            .unseal(
                RECIPIENT.to_string(),
                field(USK, "key"),
                unsealer_output.stream(),
            )
            .await
            .expect("unseal the golden streaming container");

        let plain: Vec<u8> = unsealer_output
            .written()
            .iter()
            .flat_map(|chunk| chunk.dyn_ref::<Uint8Array>().unwrap().to_vec())
            .collect();

        assert_eq!(&plain, PLAIN);
    }
}

/// The challenge exports are what lets a relay that holds only the verifying
/// key check that whoever is uploading holds the signing key for the identity
/// it reads out of a container. `pg-core` covers the crypto; these tests cover
/// the boundary the JS caller actually sees — the signature crossing as a
/// `Uint8Array` and coming back.
mod challenge {
    use super::*;

    use pg_wasm::{js_sign_challenge, js_verify_challenge};

    const CONTEXT: &str = "cryptify/upload";
    const CHALLENGE: &[u8] = b"a verifier-chosen challenge";

    #[wasm_bindgen_test]
    fn test_sign_verify_roundtrip() {
        let mut rng = rand::thread_rng();
        let setup = TestSetup::new(&mut rng);

        let key = serde_wasm_bindgen::to_value(&setup.signing_keys[0]).unwrap();
        let pol = serde_wasm_bindgen::to_value(&setup.signing_keys[0].policy).unwrap();
        let vk = serde_wasm_bindgen::to_value(&setup.ibs_pk).unwrap();

        let sig = js_sign_challenge(key.into(), CONTEXT, Uint8Array::from(CHALLENGE))
            .expect("sign the challenge");

        assert_eq!(sig.length() as usize, pg_core::ibs::gg::SIG_BYTES);

        assert!(
            js_verify_challenge(vk, pol.into(), CONTEXT, Uint8Array::from(CHALLENGE), sig)
                .expect("verify the challenge")
        );
    }

    #[wasm_bindgen_test]
    fn test_verify_rejects_another_identity() {
        let mut rng = rand::thread_rng();
        let setup = TestSetup::new(&mut rng);

        let key = serde_wasm_bindgen::to_value(&setup.signing_keys[0]).unwrap();
        let other = serde_wasm_bindgen::to_value(&setup.signing_keys[1].policy).unwrap();
        let vk = serde_wasm_bindgen::to_value(&setup.ibs_pk).unwrap();

        let sig = js_sign_challenge(key.into(), CONTEXT, Uint8Array::from(CHALLENGE))
            .expect("sign the challenge");

        assert!(
            !js_verify_challenge(vk, other.into(), CONTEXT, Uint8Array::from(CHALLENGE), sig)
                .expect("verify the challenge")
        );
    }

    /// A signature the caller mangled is a failed proof, not a thrown error: JS
    /// callers get `false` rather than an exception they have to catch.
    #[wasm_bindgen_test]
    fn test_verify_returns_false_for_a_malformed_signature() {
        let mut rng = rand::thread_rng();
        let setup = TestSetup::new(&mut rng);

        let pol = serde_wasm_bindgen::to_value(&setup.signing_keys[0].policy).unwrap();
        let vk = serde_wasm_bindgen::to_value(&setup.ibs_pk).unwrap();

        for len in [0u32, 1, (pg_core::ibs::gg::SIG_BYTES as u32) - 1] {
            let vk = vk.clone();
            let pol = pol.clone();

            assert!(!js_verify_challenge(
                vk,
                pol.into(),
                CONTEXT,
                Uint8Array::from(CHALLENGE),
                Uint8Array::new_with_length(len),
            )
            .expect("verify a signature of the wrong length"));
        }

        // The right length but not a decodable signature, which reaches the
        // decode branch instead of stopping at the length check. All-zero
        // bytes would not do: those decode fine and merely fail to verify.
        let undecodable = vec![0xffu8; pg_core::ibs::gg::SIG_BYTES];

        assert!(!js_verify_challenge(
            vk,
            pol.into(),
            CONTEXT,
            Uint8Array::from(CHALLENGE),
            Uint8Array::from(undecodable.as_slice()),
        )
        .expect("verify an undecodable signature"));
    }
}

/// Container format 3, in memory and in streaming mode, through the web backend.
///
/// pg-wasm does not expose the format-3 writer, which belongs to the rollout, so the containers
/// here are sealed with pg-core's web backend directly. They are opened through the exported
/// `Unsealer` and `StreamUnsealer`, the readers JS callers get, or through pg-core's web readers
/// where a test has to tell which check refused. Each mutation test changes one region of a
/// sealed container and requires the reader to refuse it; a round trip alone would pass just as
/// well if the binding covered nothing.
mod format_3 {
    use super::*;

    use pg_core::artifacts::SigningKeyExt;
    use pg_core::client::web::stream::{
        StreamSealerConfig as WebStreamSC, StreamUnsealerConfig as WebStreamUC,
    };
    use pg_core::client::web::{SealerMemoryConfig as WebSC, UnsealerMemoryConfig as WebUC};
    use pg_core::consts::{
        EXTENSION_CRITICAL, HEADER_SIZE_SIZE, PREAMBLE_SIZE_3, PRELUDE_SIZE, SIG_SIZE_SIZE,
        SUITE_SIZE, TAG_SIZE, VERSION_2, VERSION_3, VERSION_SIZE,
    };
    use pg_core::error::Error;
    use pg_core::ibs::gg::{Signer, SIG_BYTES};
    use wasm_streams::readable::IntoStream;
    use wasm_streams::{ReadableStream, WritableStream};

    const MESSAGE: &[u8] = b"format 3 in memory mode";

    /// Seals [`MESSAGE`] for Bob and Charlie as format 3 with pg-core's web backend.
    async fn seal_3(setup: &TestSetup, extensions: &[(u16, &[u8])]) -> Vec<u8> {
        let mut rng = rand::thread_rng();
        let mut sealer = Sealer::<_, WebSC>::new(
            &setup.ibe_pk,
            &setup.policy,
            &setup.signing_keys[0],
            &mut rng,
        )
        .unwrap()
        .with_priv_signing_key(setup.signing_keys[1].clone())
        .with_version(VERSION_3)
        .unwrap();

        for (id, data) in extensions {
            sealer = sealer.with_extension(*id, data.to_vec());
        }

        sealer
            .seal(&Uint8Array::from(MESSAGE))
            .await
            .unwrap()
            .to_vec()
    }

    /// Opens `ct` as Bob through the exported reader.
    async fn open_js(
        setup: &TestSetup,
        ct: &[u8],
    ) -> Result<(Vec<u8>, VerificationResult), JsValue> {
        let vk = serde_wasm_bindgen::to_value(&setup.ibs_pk).unwrap();
        let usk = serde_wasm_bindgen::to_value(&setup.usks[2]).unwrap();

        let res = MemoryUnsealer::new(Uint8Array::from(ct), vk)
            .await?
            .unseal("Bob".to_string(), usk)
            .await?;

        Ok((
            res.get(0).dyn_into::<Uint8Array>().unwrap().to_vec(),
            serde_wasm_bindgen::from_value(res.get(1)).unwrap(),
        ))
    }

    /// Opens `ct` as Bob through pg-core's web reader, which reports a typed error.
    async fn open_web(setup: &TestSetup, ct: &[u8]) -> Result<Vec<u8>, Error> {
        let (plain, _) = Unsealer::<_, WebUC>::new(&Uint8Array::from(ct), &setup.ibs_pk)?
            .unseal("Bob", &setup.usks[2])
            .await?;

        Ok(plain.to_vec())
    }

    /// Where the header ends and where the ciphertext starts.
    fn split_3(sealed: &[u8]) -> (usize, usize) {
        let header_len = u32::from_be_bytes(
            sealed[PREAMBLE_SIZE_3 - HEADER_SIZE_SIZE..PREAMBLE_SIZE_3]
                .try_into()
                .unwrap(),
        ) as usize;
        let header_end = PREAMBLE_SIZE_3 + header_len;
        let sig_len = u32::from_be_bytes(
            sealed[header_end..header_end + SIG_SIZE_SIZE]
                .try_into()
                .unwrap(),
        ) as usize;

        (header_end, header_end + SIG_SIZE_SIZE + sig_len)
    }

    /// Replaces the header-signature block with one `attacker` made over the same preamble ‖
    /// header, carrying `attacker`'s policy. Everything else stays byte for byte. As in
    /// `swapped_header_signature`, the block is the encoded signature followed by the encoded
    /// policy.
    fn swap_header_signature(sealed: &[u8], attacker: &SigningKeyExt) -> Vec<u8> {
        let mut rng = rand::thread_rng();
        let (header_end, ct_at) = split_3(sealed);

        let sig = Signer::default()
            .chain(&sealed[..header_end])
            .sign(&attacker.key.0, &mut rng);
        let mut block = pg_core::bincode_compat::serialize(&sig).unwrap();
        block.extend_from_slice(&pg_core::bincode_compat::serialize(&attacker.policy).unwrap());

        let mut out = sealed[..header_end].to_vec();
        out.extend_from_slice(&(block.len() as u32).to_be_bytes());
        out.extend_from_slice(&block);
        out.extend_from_slice(&sealed[ct_at..]);

        out
    }

    /// Format 3 round-trips between the backends, and the default is still format 2.
    #[wasm_bindgen_test]
    async fn test_round_trips() {
        use pg_core::client::rust::{SealerMemoryConfig as RustSC, UnsealerMemoryConfig as RustUC};

        let mut rng = rand::thread_rng();
        let setup = TestSetup::new(&mut rng);
        let expected = VerificationResult {
            public: setup.signing_keys[0].policy.clone(),
            private: Some(setup.signing_keys[1].policy.clone()),
        };

        // Web sealer, exported reader.
        let web = seal_3(&setup, &[]).await;
        assert_eq!(
            &web[PRELUDE_SIZE..PRELUDE_SIZE + VERSION_SIZE],
            &VERSION_3.to_be_bytes()
        );
        assert_eq!(
            &web[PRELUDE_SIZE + VERSION_SIZE..PRELUDE_SIZE + VERSION_SIZE + SUITE_SIZE],
            &[0, 1]
        );
        let (plain, verified) = open_js(&setup, &web).await.unwrap();
        assert_eq!(plain, MESSAGE);
        assert_eq!(verified, expected);

        // Web sealer, Rust reader.
        let (plain, verified) = Unsealer::<_, RustUC>::new(&web, &setup.ibs_pk)
            .unwrap()
            .unseal("Bob", &setup.usks[2])
            .unwrap();
        assert_eq!(plain, MESSAGE);
        assert_eq!(verified, expected);

        // Rust sealer, exported reader.
        let rust = Sealer::<_, RustSC>::new(
            &setup.ibe_pk,
            &setup.policy,
            &setup.signing_keys[0],
            &mut rng,
        )
        .unwrap()
        .with_priv_signing_key(setup.signing_keys[1].clone())
        .with_version(VERSION_3)
        .unwrap()
        .seal(MESSAGE)
        .unwrap();
        let (plain, verified) = open_js(&setup, &rust).await.unwrap();
        assert_eq!(plain, MESSAGE);
        assert_eq!(verified, expected);

        // The exported sealer has no opt-in and still writes format 2.
        let js_options = serde_wasm_bindgen::to_value(&SealOptions {
            policy: setup.policy.clone(),
            pub_sign_key: setup.signing_keys[0].clone(),
            priv_sign_key: Some(setup.signing_keys[1].clone()),
        })
        .unwrap();
        let mpk = serde_wasm_bindgen::to_value(&setup.ibe_pk).unwrap();
        let default = js_seal(mpk, js_options.into(), Uint8Array::from(MESSAGE))
            .await
            .unwrap()
            .to_vec();
        assert_eq!(
            &default[PRELUDE_SIZE..PRELUDE_SIZE + VERSION_SIZE],
            &VERSION_2.to_be_bytes()
        );
        let (plain, verified) = open_js(&setup, &default).await.unwrap();
        assert_eq!(plain, MESSAGE);
        assert_eq!(verified, expected);
    }

    /// A flipped version byte, a flipped suite byte, a swapped header-signature block and a
    /// modified header each make opening fail.
    #[wasm_bindgen_test]
    async fn test_mutations_fail() {
        let mut rng = rand::thread_rng();
        let setup = TestSetup::new(&mut rng);
        let sealed = seal_3(&setup, &[]).await;

        let version = PRELUDE_SIZE..PRELUDE_SIZE + VERSION_SIZE;
        let suite = version.end..version.end + SUITE_SIZE;

        for at in version.chain(suite) {
            for mask in [0x01, 0x80, 0xff] {
                let mut flipped = sealed.clone();
                flipped[at] ^= mask;

                assert!(
                    open_js(&setup, &flipped).await.is_err(),
                    "byte {at} ^ {mask:#04x} opened"
                );
            }
        }

        // The swapped block verifies as a header signature, which is the attack. It is AEAD
        // associated data, so WebCrypto's tag check refuses it, before the AEAD-side policy copy
        // is compared.
        let swapped = swap_header_signature(&sealed, &setup.signing_keys[4]);
        assert!(open_js(&setup, &swapped).await.is_err());
        match open_web(&setup, &swapped).await {
            Err(Error::JavaScript(_)) => {}
            other => panic!("expected WebCrypto to refuse the tag, got {other:?}"),
        }

        let (header_end, _) = split_3(&sealed);
        for at in [
            PREAMBLE_SIZE_3,
            (PREAMBLE_SIZE_3 + header_end) / 2,
            header_end - 1,
        ] {
            let mut modified = sealed.clone();
            modified[at] ^= 0x01;

            assert!(
                open_js(&setup, &modified).await.is_err(),
                "header byte {at} flipped and the container opened"
            );
        }
    }

    #[wasm_bindgen_test]
    async fn test_suite_zero_is_refused() {
        let mut rng = rand::thread_rng();
        let setup = TestSetup::new(&mut rng);
        let mut sealed = seal_3(&setup, &[]).await;

        let suite = PRELUDE_SIZE + VERSION_SIZE;
        sealed[suite..suite + SUITE_SIZE].copy_from_slice(&[0, 0]);

        assert!(open_js(&setup, &sealed).await.is_err());
        match open_web(&setup, &sealed).await {
            Err(Error::SuiteNotSupported(0)) => {}
            other => panic!("expected SuiteNotSupported(0), got {other:?}"),
        }
    }

    #[wasm_bindgen_test]
    async fn test_unknown_extensions() {
        let mut rng = rand::thread_rng();
        let setup = TestSetup::new(&mut rng);

        let critical = EXTENSION_CRITICAL | 0x0001;
        let refused = seal_3(&setup, &[(0x0001, b"fine"), (critical, b"must know")]).await;
        assert!(open_js(&setup, &refused).await.is_err());
        match open_web(&setup, &refused).await {
            Err(Error::UnknownCriticalExtension(id)) => assert_eq!(id, critical),
            other => panic!("expected UnknownCriticalExtension, got {other:?}"),
        }

        let ignored = seal_3(&setup, &[(0x0001, b"one"), (0x7fff, b"")]).await;
        let (plain, _) = open_js(&setup, &ignored)
            .await
            .expect("unknown non-critical extensions are ignored");
        assert_eq!(plain, MESSAGE);
    }

    // Streaming mode. The prefix is laid out as in memory mode, so `split_3` and
    // `swap_header_signature` above apply unchanged.

    /// One encrypted segment as it sits on the wire: segment, signature, tag.
    const SEGMENT: usize = SYMMETRIC_CRYPTO_DEFAULT_CHUNK as usize + SIG_BYTES + TAG_SIZE;

    /// A streaming payload of three segments: two full ones and a short last one.
    fn three_segments() -> Vec<u8> {
        rand_vec(2 * SYMMETRIC_CRYPTO_DEFAULT_CHUNK as usize + 1000)
    }

    /// `bytes` as `ReadableStream` chunks of at most `len` bytes, which need not line up with
    /// segments.
    fn chunks(bytes: &[u8], len: usize) -> Box<[JsValue]> {
        bytes
            .chunks(len)
            .map(|chunk| Uint8Array::from(chunk).into())
            .collect()
    }

    /// Everything a recording `WritableStream` was handed, joined.
    fn joined(output: &WritableStreamAndEvents) -> Vec<u8> {
        output
            .written()
            .iter()
            .flat_map(|chunk| chunk.dyn_ref::<Uint8Array>().unwrap().to_vec())
            .collect()
    }

    /// Seals `plain` for Bob and Charlie as a format-3 stream with pg-core's web backend.
    async fn seal_stream_3<R: rand::RngCore + rand::CryptoRng>(
        setup: &TestSetup,
        rng: &mut R,
        plain: &[u8],
        extensions: &[(u16, &[u8])],
    ) -> Vec<u8> {
        let mut sealer = Sealer::<_, WebStreamSC>::new(
            &setup.ibe_pk,
            &setup.policy,
            &setup.signing_keys[0],
            rng,
        )
        .unwrap()
        .with_priv_signing_key(setup.signing_keys[1].clone())
        .with_version(VERSION_3)
        .unwrap();

        for (id, data) in extensions {
            sealer = sealer.with_extension(*id, data.to_vec());
        }

        let mut input =
            ReadableStream::from_raw(new_readable_stream_from_array(chunks(plain, 100_000)))
                .into_stream();
        let output = new_recording_writable_stream();
        let mut sink = WritableStream::from_raw(output.stream()).into_sink();

        sealer.seal(&mut input, &mut sink).await.unwrap();

        joined(&output)
    }

    /// Opens a streamed `ct` as Bob through the exported `StreamUnsealer`.
    async fn open_stream_js(
        setup: &TestSetup,
        ct: &[u8],
    ) -> Result<(Vec<u8>, VerificationResult), JsValue> {
        let vk = serde_wasm_bindgen::to_value(&setup.ibs_pk).unwrap();
        let usk = serde_wasm_bindgen::to_value(&setup.usks[2]).unwrap();
        let output = new_recording_writable_stream();

        let res = StreamUnsealer::new(new_readable_stream_from_array(chunks(ct, 64 * 1024)), vk)
            .await?
            .unseal("Bob".to_string(), usk, output.stream())
            .await?;

        Ok((
            joined(&output),
            serde_wasm_bindgen::from_value(res).unwrap(),
        ))
    }

    /// Reads a streamed `ct` up to its payload through pg-core's web reader.
    async fn parse_stream_web(
        setup: &TestSetup,
        ct: &[u8],
    ) -> Result<Unsealer<IntoStream<'static>, WebStreamUC>, Error> {
        let input = ReadableStream::from_raw(new_readable_stream_from_array(chunks(ct, 64 * 1024)))
            .into_stream();

        Unsealer::<_, WebStreamUC>::new(input, &setup.ibs_pk).await
    }

    /// Opens a streamed `ct` as Bob through pg-core's web reader, which reports a typed error.
    async fn open_stream_web(setup: &TestSetup, ct: &[u8]) -> Result<VerificationResult, Error> {
        let output = new_recording_writable_stream();
        let sink = WritableStream::from_raw(output.stream()).into_sink();

        parse_stream_web(setup, ct)
            .await?
            .unseal("Bob", &setup.usks[2], sink)
            .await
    }

    /// Format 3 round-trips between the backends in streaming mode, over several segments, and
    /// the exported streaming sealer still writes format 2.
    #[wasm_bindgen_test]
    async fn test_stream_round_trips() {
        use pg_core::client::rust::stream::{
            SealerStreamConfig as RustSC, UnsealerStreamConfig as RustUC,
        };

        let mut rng = rand::thread_rng();
        let setup = TestSetup::new(&mut rng);
        let plain = three_segments();
        let expected = VerificationResult {
            public: setup.signing_keys[0].policy.clone(),
            private: Some(setup.signing_keys[1].policy.clone()),
        };
        let version = PRELUDE_SIZE..PRELUDE_SIZE + VERSION_SIZE;
        let suite = version.end..version.end + SUITE_SIZE;

        // Web sealer, exported reader.
        let web = seal_stream_3(&setup, &mut rng, &plain, &[]).await;
        assert_eq!(&web[version.clone()], &VERSION_3.to_be_bytes());
        assert_eq!(&web[suite], &[0, 1]);
        let (plain2, verified) = open_stream_js(&setup, &web).await.unwrap();
        assert_eq!(plain2, plain);
        assert_eq!(verified, expected);

        // Web sealer, Rust reader.
        let mut plain2 = Vec::new();
        let verified = Unsealer::<_, RustUC>::new(&mut Cursor::new(&web), &setup.ibs_pk)
            .await
            .unwrap()
            .unseal("Bob", &setup.usks[2], &mut plain2)
            .await
            .unwrap();
        assert_eq!(plain2, plain);
        assert_eq!(verified, expected);

        // Rust sealer, exported reader.
        let mut rust = Vec::new();
        Sealer::<_, RustSC>::new(
            &setup.ibe_pk,
            &setup.policy,
            &setup.signing_keys[0],
            &mut rng,
        )
        .unwrap()
        .with_priv_signing_key(setup.signing_keys[1].clone())
        .with_version(VERSION_3)
        .unwrap()
        .seal(&mut Cursor::new(&plain), &mut rust)
        .await
        .unwrap();
        assert_eq!(&rust[version.clone()], &VERSION_3.to_be_bytes());
        let (plain2, verified) = open_stream_js(&setup, &rust).await.unwrap();
        assert_eq!(plain2, plain);
        assert_eq!(verified, expected);

        // The exported streaming sealer has no opt-in and still writes format 2.
        let js_options = serde_wasm_bindgen::to_value(&SealOptions {
            policy: setup.policy.clone(),
            pub_sign_key: setup.signing_keys[0].clone(),
            priv_sign_key: Some(setup.signing_keys[1].clone()),
        })
        .unwrap();
        let mpk = serde_wasm_bindgen::to_value(&setup.ibe_pk).unwrap();
        let output = new_recording_writable_stream();
        js_stream_seal(
            mpk,
            js_options.into(),
            new_readable_stream_from_array(chunks(&plain, 100_000)),
            output.stream(),
        )
        .await
        .unwrap();
        let default = joined(&output);
        assert_eq!(&default[version], &VERSION_2.to_be_bytes());
        let (plain2, verified) = open_stream_js(&setup, &default).await.unwrap();
        assert_eq!(plain2, plain);
        assert_eq!(verified, expected);
    }

    /// A flipped version byte, a flipped suite byte, a swapped header-signature block and a
    /// modified header each make opening a stream fail.
    #[wasm_bindgen_test]
    async fn test_stream_mutations_fail() {
        let mut rng = rand::thread_rng();
        let setup = TestSetup::new(&mut rng);
        let sealed = seal_stream_3(&setup, &mut rng, &rand_vec(512), &[]).await;

        let version = PRELUDE_SIZE..PRELUDE_SIZE + VERSION_SIZE;
        let suite = version.end..version.end + SUITE_SIZE;

        for at in version.chain(suite.clone()) {
            for mask in [0x01, 0x80, 0xff] {
                let mut flipped = sealed.clone();
                flipped[at] ^= mask;

                assert!(
                    open_stream_js(&setup, &flipped).await.is_err(),
                    "byte {at} ^ {mask:#04x} opened"
                );
            }
        }

        let mut zero = sealed.clone();
        zero[suite].copy_from_slice(&[0, 0]);
        match open_stream_web(&setup, &zero).await {
            Err(Error::SuiteNotSupported(0)) => {}
            other => panic!("expected SuiteNotSupported(0), got {other:?}"),
        }

        // The swapped block verifies as a header signature, which is the attack. It is the
        // associated data of every segment, so WebCrypto refuses the first segment's tag.
        let swapped = swap_header_signature(&sealed, &setup.signing_keys[4]);
        parse_stream_web(&setup, &swapped)
            .await
            .expect("the swapped header signature still verifies — that is the attack");
        assert!(open_stream_js(&setup, &swapped).await.is_err());
        match open_stream_web(&setup, &swapped).await {
            Err(Error::JavaScript(_)) => {}
            other => panic!("expected WebCrypto to refuse the tag, got {other:?}"),
        }

        let (header_end, _) = split_3(&sealed);
        for at in [
            PREAMBLE_SIZE_3,
            (PREAMBLE_SIZE_3 + header_end) / 2,
            header_end - 1,
        ] {
            let mut modified = sealed.clone();
            modified[at] ^= 0x01;

            assert!(
                open_stream_js(&setup, &modified).await.is_err(),
                "header byte {at} flipped and the stream opened"
            );
        }
    }

    /// Every segment's associated data is the whole prefix, not only the first segment's.
    ///
    /// Two streams sealed from the same seed share their KEM encapsulation, so their key and
    /// nonce, and their prefixes differ by one non-critical extension. Segment 2 of one, moved
    /// into the other, lands under the right key, nonce and counter. Had only the first segment
    /// carried the prefix, it would decrypt and the message signature would refuse it as
    /// `IncorrectSignature`. WebCrypto's tag check has to refuse it instead.
    #[wasm_bindgen_test]
    async fn test_stream_binds_every_segment_to_the_prefix() {
        use rand::{rngs::StdRng, SeedableRng};

        let setup = TestSetup::new(&mut rand::thread_rng());
        let plain = three_segments();

        let a = seal_stream_3(&setup, &mut StdRng::seed_from_u64(524), &plain, &[]).await;
        let b = seal_stream_3(
            &setup,
            &mut StdRng::seed_from_u64(524),
            &plain,
            &[(0x0001, b"another prefix")],
        )
        .await;

        let header_a = parse_stream_web(&setup, &a).await.unwrap().header;
        let header_b = parse_stream_web(&setup, &b).await.unwrap().header;
        assert_eq!(header_a.algo, header_b.algo, "same nonce");
        assert_eq!(
            pg_core::bincode_compat::serialize(&header_a.recipients).unwrap(),
            pg_core::bincode_compat::serialize(&header_b.recipients).unwrap(),
            "same encapsulation, so the same key"
        );
        assert_ne!(
            header_a.extensions, header_b.extensions,
            "different prefixes"
        );

        // Where each payload starts.
        let (_, at_a) = split_3(&a);
        let (_, at_b) = split_3(&b);
        assert_eq!(a.len() - at_a, b.len() - at_b);
        assert_eq!((b.len() - at_b).div_ceil(SEGMENT), 3);
        open_stream_web(&setup, &b)
            .await
            .expect("b opens as sealed");

        let mut moved = b.clone();
        moved[at_b + SEGMENT..at_b + 2 * SEGMENT]
            .copy_from_slice(&a[at_a + SEGMENT..at_a + 2 * SEGMENT]);

        assert!(open_stream_js(&setup, &moved).await.is_err());
        match open_stream_web(&setup, &moved).await {
            Err(Error::JavaScript(_)) => {}
            other => panic!("expected WebCrypto to refuse segment 2's tag, got {other:?}"),
        }
    }

    #[wasm_bindgen_test]
    async fn test_stream_unknown_extensions() {
        let mut rng = rand::thread_rng();
        let setup = TestSetup::new(&mut rng);
        let plain = rand_vec(512);

        let critical = EXTENSION_CRITICAL | 0x0001;
        let refused = seal_stream_3(
            &setup,
            &mut rng,
            &plain,
            &[(0x0001, b"fine"), (critical, b"must know")],
        )
        .await;
        assert!(open_stream_js(&setup, &refused).await.is_err());
        match parse_stream_web(&setup, &refused).await {
            Err(Error::UnknownCriticalExtension(id)) => assert_eq!(id, critical),
            other => panic!("expected UnknownCriticalExtension, got {:?}", other.err()),
        }

        let ignored =
            seal_stream_3(&setup, &mut rng, &plain, &[(0x0001, b"one"), (0x7fff, b"")]).await;
        let (plain2, _) = open_stream_js(&setup, &ignored)
            .await
            .expect("unknown non-critical extensions are ignored");
        assert_eq!(plain2, plain);
    }
}
