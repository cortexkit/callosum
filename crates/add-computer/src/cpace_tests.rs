use super::*;

fn octets<const N: usize>(text: &str) -> [u8; N] {
    hex::decode(text.split_whitespace().collect::<String>())
        .unwrap()
        .try_into()
        .unwrap()
}

#[test]
fn draft_b3() {
    let ci = octets::<26>("6f630b425f726573706f6e6465720b415f696e69746961746f72");
    let sid = octets::<16>("7e4b4791d6a8ef019b936c79fb7f2c57");
    let prs = b"Password";
    let gen = generator_string(prs, &ci, &sid);
    assert_eq!(
        *gen,
        octets::<172>(
            "
        11435061636552697374726574746f3235350850617373776f726464
        00000000000000000000000000000000000000000000000000000000
        00000000000000000000000000000000000000000000000000000000
        00000000000000000000000000000000000000000000000000000000
        000000000000000000000000000000001a6f630b425f726573706f6e
        6465720b415f696e69746961746f72107e4b4791d6a8ef019b936c79
        fb7f2c57"
        )
    );
    assert_eq!(
        <[u8; 64]>::from(Sha512::digest(&*gen)),
        octets(
            "
        c63a5750e2439c17ccd8213be14fde2f87e1bc637001a97f5929c77b
        30ea0e08afbc75ace5d3d73b2842a79d01488c5fd7ea30d475ee6095
        45af1bfd1ff77c8e"
        )
    );
    let g = generator(prs, &ci, &sid);
    assert_eq!(
        g.compress().to_bytes(),
        octets(
            "
        a6fc82c3b8968fbb2e06fee81ca858586dea50d248f0c7ca6a18b0902a30b36b"
        )
    );

    let a = Scalar::from_bytes_mod_order(octets(
        "da3d23700a9e5699258aef94dc060dfda5ebb61f02a5ea77fad53f4ff0976d08",
    ));
    let b = Scalar::from_bytes_mod_order(octets(
        "d2316b454718c35362d83d69df6320f38578ed5984651435e2949762d900b80d",
    ));
    let ya = multiply(&a, &g);
    let yb = multiply(&b, &g);
    assert_eq!(
        ya,
        octets("d40fb265a7abeaee7939d91a585fe59f7053f982c296ec413c624c669308f87a")
    );
    assert_eq!(
        yb,
        octets("08bcf6e9777a9c313a3db6daa510f2d398403319c2341bd506a92e672eb7e307")
    );
    let ka = multiply_verified(&a, &yb).unwrap();
    let kb = multiply_verified(&b, &ya).unwrap();
    assert_eq!(
        *ka,
        octets("e22b1ef7788f661478f3cddd4c600774fc0f41e6b711569190ff88fa0e607e09")
    );
    assert_eq!(*kb, *ka);

    let ir = lv_cat(&[&ya, b"ADa", &yb, b"ADb"]);
    assert_eq!(
        ir,
        octets::<74>(
            "
        20d40fb265a7abeaee7939d91a585fe59f7053f982c296ec413c624c
        669308f87a034144612008bcf6e9777a9c313a3db6daa510f2d39840
        3319c2341bd506a92e672eb7e30703414462"
        )
    );
    let prefix = lv_cat(&[ISK_DSI, &sid, &ka[..]]);
    assert_eq!(
        [prefix.as_slice(), &ir].concat(),
        octets::<146>(
            "
        15435061636552697374726574746f3235355f49534b107e4b4791d6
        a8ef019b936c79fb7f2c5720e22b1ef7788f661478f3cddd4c600774
        fc0f41e6b711569190ff88fa0e607e0920d40fb265a7abeaee7939d9
        1a585fe59f7053f982c296ec413c624c669308f87a034144612008bc
        f6e9777a9c313a3db6daa510f2d398403319c2341bd506a92e672eb7
        e30703414462"
        )
    );
    let expected = octets(
        "
        4c5469a16b2364c4b944ebc1a79e51d1674ad47db26e8718154f59fa
        ebfaa52d8346f30aa58377117eb20d527f2cbc5c76381f7fd372e89d
        f8239f87f2e02ed1",
    );
    assert_eq!(*isk(&sid, &ka, &ir), expected);
    assert_eq!(*isk(&sid, &kb, &ir), expected);

    // CPace's parallel mode prefixes the ordered messages with "oc". This crate
    // only uses initiator/responder order; check the shared derivation on both inputs.
    let oc = [b"oc".as_slice(), &ir].concat();
    assert_eq!(
        [prefix.as_slice(), &oc].concat(),
        octets::<148>(
            "
        15435061636552697374726574746f3235355f49534b107e4b4791d6
        a8ef019b936c79fb7f2c5720e22b1ef7788f661478f3cddd4c600774
        fc0f41e6b711569190ff88fa0e607e096f6320d40fb265a7abeaee79
        39d91a585fe59f7053f982c296ec413c624c669308f87a0341446120
        08bcf6e9777a9c313a3db6daa510f2d398403319c2341bd506a92e67
        2eb7e30703414462"
        )
    );
    assert_eq!(
        *isk(&sid, &ka, &oc),
        octets(
            "
        980dcc5a1c52ceea031e75f38ed266586616488c5c5780285fcbcf79
        087c7bcdbd993502eee606b718ba31e840a000a7b7befe15ea427c5c
        fe88344fa1237f35"
        )
    );
    // The published CPace hashes use "CPaceSidOutput" from the protocol text,
    // not the shorter "CPaceSidOut" label printed next to the vectors.
    let sid_out = |transcript: &[u8]| {
        <[u8; 64]>::from(
            Sha512::new()
                .chain_update(b"CPaceSidOutput")
                .chain_update(transcript)
                .finalize(),
        )
    };
    assert_eq!(
        sid_out(&ir),
        octets(
            "
        2a76d3bbc499dfdc4dcacc9ff042f4e1a54e3843258e100ccd7c60f0
        a541f9d3ebf025e68a460dde218bd39f0711bc6fa11409c9d7b69d8c
        cf6b32fc51ddb699"
        )
    );
    assert_eq!(
        sid_out(&oc),
        octets(
            "
        ca4b50700c46203ccd10bc0e9f31095e508189cb59857537be561048
        d34b9ed9a9697af11c998f484c3d783b0b531434caa6835d4c32344f
        cd17160c9c348fc7"
        )
    );
}

#[test]
fn draft_b3_scalar_verification() {
    let s = Scalar::from_bytes_mod_order(octets(
        "7cd0e075fa7955ba52c02759a6c90dbbfc10e6d40aea8d283e407d88cf538a05",
    ));
    let x = octets("2c3c6b8c4f3800e7aef6864025b4ed79bd599117e427c41bd47d93d654b4a51c");
    let expected = octets("7c13645fe790a468f62c39beb7388e541d8405d1ade69d1778c5fe3e7f6b600e");
    assert_eq!(multiply(&s, &point(&x).unwrap()), expected);
    assert_eq!(*multiply_verified(&s, &x).unwrap(), expected);
    let invalid = octets("2b3c6b8c4f3800e7aef6864025b4ed79bd599117e427c41bd47d93d654b4a51c");
    assert!(multiply_verified(&s, &invalid).is_none());
    assert!(multiply_verified(&s, &[0; 32]).is_none());
    assert!(multiply_verified(&Scalar::ZERO, &x).is_none());
}
