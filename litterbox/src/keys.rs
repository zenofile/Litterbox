use anyhow::{Context, Result, anyhow, bail};
use argon2::Argon2;
use inquire::{Confirm, MultiSelect, Password};
use nix::errno::Errno;
use nix::fcntl::{Flock, FlockArg};
use russh::keys::{
    Algorithm, EcdsaCurve, PrivateKey, decode_secret_key,
    pkcs8::{decode_pkcs8, encode_pkcs8_encrypted},
    ssh_key::LineEnding,
};
use serde::{Deserialize, Serialize};
use std::{
    fmt,
    fs::{File, OpenOptions},
    io::Read,
    os::unix::fs::OpenOptionsExt,
    path::Path,
};

use crate::{agent::AgentKey, files};

struct KeyfileLock(#[allow(dead_code)] Flock<File>);

impl fmt::Debug for KeyfileLock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KeyfileLock(..)")
    }
}

impl KeyfileLock {
    fn acquire() -> Result<Self> {
        let lock_path = files::keyfile_lock_path()?;
        files::ensure_parent_dir(&lock_path)?;
        let mut file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .mode(0o600)
            .open(&lock_path)
            .with_context(|| format!("Failed to open keyfile lock {lock_path:?}"))?;

        loop {
            match Flock::lock(file, FlockArg::LockExclusive) {
                Ok(guard) => return Ok(Self(guard)),
                Err((returned, Errno::EINTR)) => file = returned,
                Err((_, cause)) => {
                    return Err(anyhow!(
                        "Failed to lock keyfile lock {lock_path:?}: {cause}"
                    ));
                }
            }
        }
    }
}

fn generate_private_key() -> PrivateKey {
    PrivateKey::random(
        &mut rand::rng(),
        Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP384,
        },
    )
    .expect("ECDSA P-384 should be supported.")
}

fn key_to_openssh(key: &PrivateKey) -> Result<String> {
    Ok(key.to_openssh(LineEnding::LF)?.to_string())
}

fn hash_password(password: &str) -> Result<String> {
    use argon2::password_hash::PasswordHasher;

    Argon2::default()
        .hash_password(password.as_bytes())
        .map(|hash| hash.to_string())
        .map_err(|err| anyhow!("Failed to hash password: {err}"))
}

fn check_password(password: &str, hash: &str) -> Result<bool> {
    use argon2::password_hash::{PasswordVerifier, phc::PasswordHash};

    let parsed_hash =
        PasswordHash::new(hash).map_err(|err| anyhow!("Stored password hash is invalid: {err}"))?;

    Ok(Argon2::default()
        .verify_password(password.as_bytes(), &parsed_hash)
        .is_ok())
}

fn prompt_masked_password(label: &str, with_confirmation: bool) -> Result<String> {
    let mut prompt = Password::new(label).with_display_mode(inquire::PasswordDisplayMode::Masked);
    if !with_confirmation {
        prompt = prompt.without_confirmation();
    }
    Ok(prompt.prompt()?)
}

#[derive(Debug, Deserialize, Serialize)]
struct Key {
    name: String,
    encrypted_key: Vec<u8>,
    attached_litterboxes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    no_confirm_litterboxes: Vec<String>,
}

impl Key {
    fn new(name: &str, password: &str, private_key: &PrivateKey) -> Result<Self> {
        Ok(Self {
            name: name.to_owned(),
            encrypted_key: Self::encrypt(private_key, password)?,
            attached_litterboxes: Vec::new(),
            no_confirm_litterboxes: Vec::new(),
        })
    }

    fn is_attached(&self, lbx_name: &str) -> bool {
        self.attached_litterboxes
            .iter()
            .any(|name| name == lbx_name)
    }

    fn is_no_confirm(&self, lbx_name: &str) -> bool {
        self.no_confirm_litterboxes
            .iter()
            .any(|name| name == lbx_name)
    }

    fn attach(&mut self, lbx_name: &str, no_confirm: bool) -> Result<AttachOutcome> {
        files::validate_lbx_name(lbx_name)?;

        if self.is_attached(lbx_name) {
            if self.is_no_confirm(lbx_name) == no_confirm {
                bail!(
                    "Key \"{}\" is already attached to litterbox \"{lbx_name}\"",
                    self.name
                );
            }

            if no_confirm {
                self.no_confirm_litterboxes.push(lbx_name.to_owned());
            } else {
                self.no_confirm_litterboxes.retain(|name| name != lbx_name);
            }

            return Ok(AttachOutcome::Updated);
        }

        self.attached_litterboxes.push(lbx_name.to_owned());
        if no_confirm {
            self.no_confirm_litterboxes.push(lbx_name.to_owned());
        }

        Ok(AttachOutcome::Attached)
    }

    fn detach(&mut self, to_remove: &[String]) {
        self.attached_litterboxes
            .retain(|name| !to_remove.contains(name));
        self.no_confirm_litterboxes
            .retain(|name| !to_remove.contains(name));
    }

    fn encrypt(private_key: &PrivateKey, password: &str) -> Result<Vec<u8>> {
        encode_pkcs8_encrypted(password.as_bytes(), 10, private_key)
            .map_err(|err| anyhow!("Failed to encrypt SSH key: {err}"))
    }

    fn decrypt(&self, password: &str) -> Result<PrivateKey> {
        decode_pkcs8(&self.encrypted_key, Some(password.as_bytes()))
            .map_err(|err| anyhow!("Failed to decrypt SSH key \"{}\": {err}", self.name))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyAttachment {
    pub litterbox: String,
    pub no_confirm: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeySummary {
    pub name: String,
    pub attachments: Vec<KeyAttachment>,
}

impl From<&Key> for KeySummary {
    fn from(value: &Key) -> Self {
        Self {
            name: value.name.clone(),
            attachments: value
                .attached_litterboxes
                .iter()
                .map(|name| KeyAttachment {
                    litterbox: name.clone(),
                    no_confirm: value.is_no_confirm(name),
                })
                .collect(),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum AttachOutcome {
    Attached,
    Updated,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct Keys {
    #[serde(default)]
    version: u32,
    password_hash: String,
    keys: Vec<Key>,
    #[serde(skip)]
    _lock: Option<KeyfileLock>,
}

impl Keys {
    fn save_to_file(&self) -> Result<()> {
        let path = files::keyfile_path()?;
        let contents = ron::ser::to_string(self).context("failed to serialise keys")?;
        files::write_private_file(&path, &contents)
    }

    fn init_default() -> Result<Self> {
        eprintln!("Please enter a password to encrypt your keys.");
        let password = prompt_masked_password("Password:", true)?;
        let s = Self {
            version: 2,
            password_hash: hash_password(&password)?,
            keys: Vec::new(),
            _lock: None,
        };

        s.save_to_file()?;
        Ok(s)
    }

    /// Load an existing keyfile without prompting to create a new one.
    pub fn load_existing() -> Result<Option<Self>> {
        let keyfile = files::keyfile_path()?;
        if !keyfile.exists() {
            return Ok(None);
        }

        let contents = files::read_file(keyfile.as_path())?;
        let keys: Self = ron::from_str(&contents)?;

        if keys.version < 2 {
            bail!(
                "Your key file ({}) uses an older format that is incompatible with this version.\n\
                 A breaking change in the SSH key encryption library prevents decrypting existing keys.\n\
                 \n\
                 To migrate your keys:\n\
                 1. Downgrade Litterbox to version 0.4.2\n\
                 2. Make a backup: `cp {} {}.bak`\n\
                 3. Export all your keys: `litterbox keys export <name> <file>`\n\
                 4. Delete the keys file: `rm {}`\n\
                 5. Update to the latest version of Litterbox\n\
                 6. Run Litterbox again (a new keys file will be created)\n\
                 7. Import all your keys: `litterbox keys import <name> <file>`\n\
                 8. Delete the exported key files since they are not encrypted",
                keyfile.display(),
                keyfile.display(),
                keyfile.display(),
                keyfile.display(),
            );
        }

        Ok(Some(keys))
    }

    /// Load the keyfile for read-only use without holding the writer lock.
    /// If the file does not exist yet, acquires the lock before initializing.
    pub fn load() -> Result<Self> {
        if let Some(keys) = Self::load_existing()? {
            return Ok(keys);
        }

        let _lock = KeyfileLock::acquire()?;
        if let Some(keys) = Self::load_existing()? {
            return Ok(keys);
        }

        eprintln!("Keys file does not exist yet. A new one will be created.");
        Self::init_default()
    }

    /// Acquire the exclusive keyfile lock and load the keyfile for mutation.
    /// The lock remains held until the returned `Keys` value is dropped.
    pub fn load_for_write() -> Result<Self> {
        let lock = KeyfileLock::acquire()?;
        let mut keys = match Self::load_existing()? {
            Some(keys) => keys,
            None => {
                eprintln!("Keys file does not exist yet. A new one will be created.");
                Self::init_default()?
            }
        };
        keys._lock = Some(lock);
        Ok(keys)
    }

    pub fn summaries(&self) -> Vec<KeySummary> {
        self.keys.iter().map(KeySummary::from).collect()
    }

    fn reencrypt_all(&mut self, old_password: &str, new_password: &str) -> Result<()> {
        let reencrypted: Vec<Vec<u8>> = self
            .keys
            .iter()
            .map(|key| {
                let decrypted = key.decrypt(old_password)?;
                Key::encrypt(&decrypted, new_password)
            })
            .collect::<Result<_>>()?;
        let new_hash = hash_password(new_password)?;

        for (key, encrypted_key) in self.keys.iter_mut().zip(reencrypted) {
            key.encrypted_key = encrypted_key;
        }
        self.password_hash = new_hash;
        Ok(())
    }

    pub fn change_password(&mut self) -> Result<()> {
        let old_password = self.prompt_password()?;
        let new_password = prompt_masked_password("New password:", true)?;

        self.reencrypt_all(&old_password, &new_password)?;
        self.save_to_file()?;
        Ok(())
    }

    fn prompt_password(&self) -> Result<String> {
        eprintln!("Please enter the password you chose to encrypt your keys.");

        loop {
            let password = prompt_masked_password("Password:", false)?;

            if check_password(&password, &self.password_hash)? {
                return Ok(password);
            } else {
                eprintln!("The provided password is not correct. Please try again.");
            }
        }
    }

    fn key(&self, key_name: &str) -> Option<&Key> {
        self.keys.iter().find(|key| key.name == key_name)
    }

    fn require_key(&self, key_name: &str) -> Result<&Key> {
        self.key(key_name)
            .ok_or_else(|| anyhow!("Key \"{key_name}\" does not exist"))
    }

    fn require_key_mut(&mut self, key_name: &str) -> Result<&mut Key> {
        self.keys
            .iter_mut()
            .find(|key| key.name == key_name)
            .ok_or_else(|| anyhow!("Key \"{key_name}\" does not exist"))
    }

    fn ensure_key_missing(&self, key_name: &str) -> Result<()> {
        if self.key(key_name).is_some() {
            bail!("Key \"{key_name}\" already exists.");
        }
        Ok(())
    }

    /// Generate a new key, or offer to regenerate it if a key with this name already exists.
    /// Regenerating keeps the key's name and the litterboxes it is attached to.
    pub fn generate(&mut self, key_name: &str) -> Result<()> {
        if self.key(key_name).is_none() {
            let private_key = generate_private_key();
            self.add(key_name, &private_key)?;

            eprintln!("Generated key \"{key_name}\". Its public key is:");
            println!("{}", private_key.public_key().to_openssh()?);
            return Ok(());
        }

        let confirmed = Confirm::new(&format!(
            "Key \"{key_name}\" already exists. Regenerate it? This permanently destroys the current private key."
        ))
        .with_default(false)
        .prompt()?;
        if !confirmed {
            eprintln!("Aborted. Key \"{key_name}\" was not changed.");
            return Ok(());
        }

        let private_key = generate_private_key();
        let password = self.prompt_password()?;
        let encrypted_key = Key::encrypt(&private_key, &password)?;
        let key = self.require_key_mut(key_name)?;
        key.encrypted_key = encrypted_key;
        let is_attached = !key.attached_litterboxes.is_empty();
        self.save_to_file()?;

        eprintln!("Regenerated key \"{key_name}\". Its new public key is:");
        println!("{}", private_key.public_key().to_openssh()?);
        eprintln!("N.B. update the public key wherever the old one was authorised!");
        if is_attached {
            eprintln!("N.B. running litterboxes won't be affected until they are restarted!!");
        }

        Ok(())
    }

    fn add(&mut self, key_name: &str, private_key: &PrivateKey) -> Result<()> {
        let password = self.prompt_password()?;
        let key = Key::new(key_name, &password, private_key)?;

        self.keys.push(key);
        self.save_to_file()
    }

    pub fn delete(&mut self, key_name: &str) -> Result<()> {
        let index = self
            .keys
            .iter()
            .position(|k| k.name == key_name)
            .ok_or_else(|| anyhow!("Key \"{key_name}\" does not exist"))?;

        self.keys.remove(index);
        self.save_to_file()?;
        eprintln!("Deleted key \"{key_name}\"");
        Ok(())
    }

    fn attach_in_memory(
        &mut self,
        key_name: &str,
        litterbox_name: &str,
        no_confirm: bool,
    ) -> Result<AttachOutcome> {
        self.require_key_mut(key_name)?
            .attach(litterbox_name, no_confirm)
    }

    pub fn attach(&mut self, key_name: &str, litterbox_name: &str, no_confirm: bool) -> Result<()> {
        let outcome = self.attach_in_memory(key_name, litterbox_name, no_confirm)?;
        self.save_to_file()?;

        match outcome {
            AttachOutcome::Attached if no_confirm => {
                eprintln!(
                    "Attached \"{key_name}\" to litterbox \"{litterbox_name}\" without confirmation!"
                );
            }
            AttachOutcome::Attached => {
                eprintln!("Attached \"{key_name}\" to litterbox \"{litterbox_name}\"!");
            }
            AttachOutcome::Updated if no_confirm => {
                eprintln!(
                    "Updated \"{key_name}\" on litterbox \"{litterbox_name}\" (confirmation disabled)!"
                );
            }
            AttachOutcome::Updated => {
                eprintln!(
                    "Updated \"{key_name}\" on litterbox \"{litterbox_name}\" (confirmation enabled)!"
                );
            }
        }
        eprintln!("N.B. running litterboxes won't be affected until they are restarted!!");
        Ok(())
    }

    fn detach_litterboxes(&mut self, key_name: &str, to_remove: &[String]) -> Result<()> {
        self.require_key_mut(key_name)?.detach(to_remove);
        Ok(())
    }

    pub fn detach(&mut self, key_name: &str) -> Result<()> {
        let attached_litterboxes = self.require_key(key_name)?.attached_litterboxes.clone();

        let to_remove = MultiSelect::new(
            "Select the litterboxes you want to detach:",
            attached_litterboxes,
        )
        .prompt()?;

        self.detach_litterboxes(key_name, &to_remove)?;
        self.save_to_file()?;
        eprintln!(
            "Detached {len} {lbox_word} from \"{key_name}\"!",
            len = to_remove.len(),
            lbox_word = if to_remove.len() == 1 {
                "litterbox"
            } else {
                "litterboxes"
            }
        );
        eprintln!("N.B. running litterboxes won't be affected until they are restarted!!");
        Ok(())
    }

    fn attached_keys(&self, lbx_name: &str) -> Vec<&Key> {
        self.keys
            .iter()
            .filter(|key| key.is_attached(lbx_name))
            .collect()
    }

    fn has_attached_keys(&self, lbx_name: &str) -> bool {
        !self.attached_keys(lbx_name).is_empty()
    }

    pub fn confirmed_key_names(&self, lbx_name: &str) -> Vec<String> {
        self.attached_keys(lbx_name)
            .into_iter()
            .filter(|key| !key.is_no_confirm(lbx_name))
            .map(|key| key.name.clone())
            .collect()
    }

    pub fn password_if_needed(&self, lbx_name: &str) -> Result<Option<String>> {
        if self.has_attached_keys(lbx_name) {
            let password = self.prompt_password()?;
            Ok(Some(password))
        } else {
            Ok(None)
        }
    }

    pub fn decrypt_attached_keys(&self, lbx_name: &str, password: &str) -> Result<Vec<AgentKey>> {
        self.attached_keys(lbx_name)
            .into_iter()
            .map(|key| {
                Ok(AgentKey {
                    name: key.name.clone(),
                    private_key: key.decrypt(password)?,
                    require_confirm: !key.is_no_confirm(lbx_name),
                })
            })
            .collect()
    }

    fn decrypt_key(&self, key_name: &str) -> Result<PrivateKey> {
        let key = self.require_key(key_name)?;
        let keys_password = self.prompt_password()?;
        key.decrypt(&keys_password)
    }

    pub fn print(&self, key_name: &str, private: bool) -> Result<()> {
        let decrypted = self.decrypt_key(key_name)?;

        let output = if private {
            key_to_openssh(&decrypted)?
        } else {
            decrypted.public_key().to_openssh()?.to_string()
        };

        println!("{output}");
        Ok(())
    }

    pub fn export(&self, key_name: &str, path: &Path) -> Result<()> {
        let decrypted = self.decrypt_key(key_name)?;
        let output = key_to_openssh(&decrypted)?;

        files::write_private_file(path, &output)?;
        eprintln!("Warning: The exported private key is unencrypted. Store it in a secure place!");
        eprintln!("Exported key \"{key_name}\" to {path:?}");

        Ok(())
    }

    pub fn import_key(&mut self, key_name: &str, file_path: &Path) -> Result<()> {
        self.ensure_key_missing(key_name)?;

        let mut secret = String::new();
        std::fs::File::open(file_path)
            .context("When opening file path")?
            .read_to_string(&mut secret)
            .context("When reading file")?;

        let mut password: Option<String> = None;
        let private_key = loop {
            use russh::keys::Error;
            use russh::keys::ssh_key::Error as SshKeyError;

            match decode_secret_key(&secret, password.as_deref()) {
                Ok(priv_key) => break priv_key,

                Err(Error::KeyIsEncrypted | Error::SshKey(SshKeyError::Crypto)) => {
                    if password.is_none() {
                        eprintln!("The key is encrypted. Please enter its password.");
                    } else {
                        eprintln!("The provided password is not correct. Please try again.");
                    };

                    password = Some(prompt_masked_password("Password:", false)?);
                }

                Err(cause) => bail!(cause),
            }
        };

        self.add(key_name, &private_key)?;
        eprintln!("Key \"{key_name}\" has been imported.");

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn can_hash_and_verify_password() {
        let password = "some_random_pass";
        let hash = hash_password(password).unwrap();
        assert_ne!(password, &hash);

        assert!(check_password(password, &hash).unwrap());
        assert!(!check_password("wrong_pass", &hash).unwrap());
        assert!(check_password(password, "not-a-valid-phc-hash").is_err());
    }

    #[test]
    fn can_encrypt_and_decrypt_password() {
        let password = "SomePassword";
        let original_key = generate_private_key();

        let encrypted_key = Key {
            name: "test-key".to_string(),
            encrypted_key: Key::encrypt(&original_key, password).unwrap(),
            attached_litterboxes: Vec::new(),
            no_confirm_litterboxes: Vec::new(),
        };
        let decrypted_key = encrypted_key.decrypt(password).unwrap();
        assert_eq!(decrypted_key, original_key);
        assert!(encrypted_key.decrypt("WrongPassword").is_err());
    }

    #[test]
    fn export_import_round_trip() {
        let key = generate_private_key();

        let exported = key_to_openssh(&key).unwrap();
        let imported = decode_secret_key(&exported, None).unwrap();

        assert_eq!(
            key.public_key().to_openssh().unwrap(),
            imported.public_key().to_openssh().unwrap()
        );
    }

    #[test]
    fn legacy_v2_ron_deserializes_without_no_confirm_field() {
        let legacy_ron = r#"(version:2,password_hash:"hash",keys:[(name:"dev",encrypted_key:[1,2,3],attached_litterboxes:["box1"])])"#;
        let keys: Keys = ron::from_str(legacy_ron).expect("legacy v2 RON should deserialize");
        let key = keys.key("dev").expect("key should exist");

        assert_eq!(key.attached_litterboxes, vec!["box1"]);
        assert!(!key.is_no_confirm("box1"));
    }

    #[test]
    fn attach_toggle_and_detach_no_confirm() {
        let mut keys = Keys {
            version: 2,
            password_hash: String::new(),
            keys: vec![Key {
                name: "dev".to_string(),
                encrypted_key: Vec::new(),
                attached_litterboxes: Vec::new(),
                no_confirm_litterboxes: Vec::new(),
            }],
            _lock: None,
        };

        assert_eq!(
            keys.attach_in_memory("dev", "box1", false).unwrap(),
            AttachOutcome::Attached
        );
        assert!(!keys.key("dev").unwrap().is_no_confirm("box1"));

        // Re-attaching with the same setting fails
        assert!(keys.attach_in_memory("dev", "box1", false).is_err());

        // Toggling to --no-confirm succeeds
        assert_eq!(
            keys.attach_in_memory("dev", "box1", true).unwrap(),
            AttachOutcome::Updated
        );
        assert!(keys.key("dev").unwrap().is_no_confirm("box1"));

        // Re-attaching with --no-confirm again fails
        assert!(keys.attach_in_memory("dev", "box1", true).is_err());

        // Toggling back to confirmation enabled succeeds
        assert_eq!(
            keys.attach_in_memory("dev", "box1", false).unwrap(),
            AttachOutcome::Updated
        );
        assert!(!keys.key("dev").unwrap().is_no_confirm("box1"));

        // Attach second box with --no-confirm and verify summary mapping
        assert_eq!(
            keys.attach_in_memory("dev", "box2", true).unwrap(),
            AttachOutcome::Attached
        );
        let summary = KeySummary::from(keys.key("dev").unwrap());
        assert_eq!(
            summary,
            KeySummary {
                name: "dev".to_string(),
                attachments: vec![
                    KeyAttachment {
                        litterbox: "box1".to_string(),
                        no_confirm: false,
                    },
                    KeyAttachment {
                        litterbox: "box2".to_string(),
                        no_confirm: true,
                    },
                ],
            }
        );

        // Detach cleans up both lists
        keys.detach_litterboxes("dev", &["box2".to_string()])
            .unwrap();
        let key = keys.key("dev").unwrap();
        assert_eq!(key.attached_litterboxes, vec!["box1"]);
        assert!(key.no_confirm_litterboxes.is_empty());
    }

    #[test]
    fn decrypt_attached_keys_maps_confirmation_policy_per_litterbox() {
        let password = "secret";
        let key_a = generate_private_key();
        let key_b = generate_private_key();
        let key_c = generate_private_key();

        let mut keys = Keys {
            version: 2,
            password_hash: hash_password(password).unwrap(),
            keys: vec![
                Key::new("confirm-key", password, &key_a).unwrap(),
                Key::new("auto-key", password, &key_b).unwrap(),
                Key::new("other-key", password, &key_c).unwrap(),
            ],
            _lock: None,
        };

        keys.attach_in_memory("confirm-key", "box1", false).unwrap();
        keys.attach_in_memory("auto-key", "box1", true).unwrap();
        keys.attach_in_memory("other-key", "box2", false).unwrap();

        let decrypted = keys.decrypt_attached_keys("box1", password).unwrap();
        assert_eq!(decrypted.len(), 2);
        assert_eq!(decrypted[0].name, "confirm-key");
        assert!(decrypted[0].require_confirm);
        assert_eq!(decrypted[0].private_key, key_a);

        assert_eq!(decrypted[1].name, "auto-key");
        assert!(!decrypted[1].require_confirm);
        assert_eq!(decrypted[1].private_key, key_b);

        assert!(keys.decrypt_attached_keys("box1", "wrong-secret").is_err());

        // Atomic password change keeps keys untouched on error and updates all on success.
        assert!(keys.reencrypt_all("wrong-secret", "new-secret").is_err());
        assert!(keys.decrypt_attached_keys("box1", password).is_ok());

        keys.reencrypt_all(password, "new-secret").unwrap();
        assert!(check_password("new-secret", &keys.password_hash).unwrap());
        assert_eq!(
            keys.decrypt_attached_keys("box1", "new-secret").unwrap()[0].private_key,
            key_a
        );

        assert_eq!(keys.confirmed_key_names("box1"), vec!["confirm-key"]);
        assert_eq!(keys.confirmed_key_names("box2"), vec!["other-key"]);
        assert!(keys.confirmed_key_names("box3").is_empty());

        let err = keys.require_key("missing").unwrap_err();
        assert_eq!(err.to_string(), "Key \"missing\" does not exist");

        assert!(
            keys.attach_in_memory("confirm-key", "../bad", false)
                .is_err()
        );
    }

    #[test]
    fn load_for_write_serializes_concurrent_keyfile_updates() {
        use crate::env::test_env::EnvGuard;
        use std::sync::{Arc, Barrier};

        let dir =
            std::env::temp_dir().join(format!("litterbox-keys-lock-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let _env_guard = EnvGuard::set(&[("XDG_DATA_HOME", Some(dir.to_str().unwrap()))]);

        let initial = Keys {
            version: 2,
            password_hash: String::new(),
            keys: vec![
                Key {
                    name: "key-a".into(),
                    encrypted_key: Vec::new(),
                    attached_litterboxes: Vec::new(),
                    no_confirm_litterboxes: Vec::new(),
                },
                Key {
                    name: "key-b".into(),
                    encrypted_key: Vec::new(),
                    attached_litterboxes: Vec::new(),
                    no_confirm_litterboxes: Vec::new(),
                },
            ],
            _lock: None,
        };
        initial.save_to_file().unwrap();

        let barrier = Arc::new(Barrier::new(2));
        let b1 = Arc::clone(&barrier);
        let t1 = std::thread::spawn(move || {
            b1.wait();
            let mut keys = Keys::load_for_write().unwrap();
            std::thread::sleep(std::time::Duration::from_millis(40));
            keys.attach("key-a", "box1", false).unwrap();
        });
        let b2 = Arc::clone(&barrier);
        let t2 = std::thread::spawn(move || {
            b2.wait();
            let mut keys = Keys::load_for_write().unwrap();
            keys.attach("key-b", "box2", true).unwrap();
        });

        t1.join().unwrap();
        t2.join().unwrap();

        let final_keys = Keys::load_existing().unwrap().unwrap();
        assert!(final_keys.key("key-a").unwrap().is_attached("box1"));
        assert!(final_keys.key("key-b").unwrap().is_attached("box2"));
        assert!(final_keys.key("key-b").unwrap().is_no_confirm("box2"));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
