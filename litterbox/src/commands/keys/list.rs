use crate::keys::{KeySummary, Keys};
use anyhow::Result;
use clap::Args;
use tabled::{Table, Tabled};

#[derive(Tabled)]
struct KeyTableRow {
    name: String,
    attached_litterboxes: String,
}

impl From<KeySummary> for KeyTableRow {
    fn from(value: KeySummary) -> Self {
        Self {
            name: value.name,
            attached_litterboxes: value
                .attachments
                .into_iter()
                .map(|attachment| {
                    if attachment.no_confirm {
                        format!("{} (no-confirm)", attachment.litterbox)
                    } else {
                        attachment.litterbox
                    }
                })
                .collect::<Vec<_>>()
                .join(","),
        }
    }
}

/// List all the keys that are being managed
#[derive(Args, Debug)]
pub struct Command {}

impl Command {
    pub fn run(self, keys: Keys) -> Result<()> {
        let table_rows: Vec<KeyTableRow> = keys.summaries().into_iter().map(Into::into).collect();
        let table = Table::new(table_rows);

        println!("{table}");

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::KeyAttachment;

    #[test]
    fn key_table_row_formats_no_confirm_attachments() {
        let row = KeyTableRow::from(KeySummary {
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
        });

        assert_eq!(row.name, "dev");
        assert_eq!(row.attached_litterboxes, "box1,box2 (no-confirm)");
    }
}
