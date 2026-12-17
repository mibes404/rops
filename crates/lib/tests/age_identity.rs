#![cfg(all(feature = "age", feature = "yaml", feature = "aes-gcm", feature = "sha2"))]

use rops::{
    cryptography::{cipher::AES256GCM, hasher::SHA512},
    file::{builder::RopsFileBuilder, format::YamlFileFormat, metadata::PartialEncryptionConfig, state::EncryptedFile, RopsFile},
    integration::AgeIntegration,
};

const PLAINTEXT: &str = "message: example\nlabel_unencrypted: original\n";
type EncryptedYaml = RopsFile<EncryptedFile<AES256GCM, SHA512>, YamlFileFormat>;

fn encrypted_yaml(identity: &age::x25519::Identity) -> String {
    RopsFileBuilder::<YamlFileFormat>::new(PLAINTEXT)
        .expect("the sample must be valid YAML")
        .with_partial_encryption(PartialEncryptionConfig::UnencryptedSuffix("_unencrypted".into()))
        .add_integration_key::<AgeIntegration>(identity.to_public())
        .encrypt::<AES256GCM, SHA512>()
        .expect("encryption for the generated recipient must succeed")
        .to_string()
}

#[test]
fn decrypts_with_the_supplied_identity() {
    let identity = age::x25519::Identity::generate();
    let file = encrypted_yaml(&identity)
        .parse::<EncryptedYaml>()
        .expect("encrypted YAML must parse");
    let decrypted = file
        .decrypt_with_age_identity::<YamlFileFormat>(&identity)
        .expect("the matching identity must decrypt without configuring local keys");
    assert_eq!(decrypted.map().to_string(), PLAINTEXT, "decryption must recover the original YAML");
}

#[test]
fn rejects_an_identity_without_a_matching_recipient() {
    let file = encrypted_yaml(&age::x25519::Identity::generate())
        .parse::<EncryptedYaml>()
        .expect("encrypted YAML must parse");
    assert!(
        file.decrypt_with_age_identity::<YamlFileFormat>(&age::x25519::Identity::generate())
            .is_err(),
        "an unrelated identity must not decrypt the file"
    );
}

#[test]
fn rejects_a_modified_unencrypted_field() {
    let identity = age::x25519::Identity::generate();
    let ciphertext = encrypted_yaml(&identity).replace("label_unencrypted: original", "label_unencrypted: changed");
    assert!(
        ciphertext.contains("label_unencrypted: changed"),
        "the fixture must contain the modified cleartext field"
    );
    let file = ciphertext.parse::<EncryptedYaml>().expect("the modified YAML must still parse");
    let error = file
        .decrypt_with_age_identity::<YamlFileFormat>(&identity)
        .expect_err("the MAC must detect changes to the unencrypted field");
    assert!(
        error.to_string().starts_with("invalid MAC"),
        "the modified field must fail MAC verification: {error}"
    );
}
