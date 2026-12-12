use anyhow::Result;
use clap::Args;
use eframe::egui;

use crate::agent::{UserRequest, UserResponse};

struct ConfirmationDialog<'a> {
    user_response: &'a mut UserResponse,
    user_request: &'a UserRequest,
    lbx_name: &'a str,
    key_name: Option<&'a str>,
}

impl ConfirmationDialog<'_> {
    fn add_response_button(
        &mut self,
        ui: &mut egui::Ui,
        label: &str,
        response: UserResponse,
        min_width: f32,
    ) {
        if ui
            .add(egui::Button::new(label).min_size(egui::vec2(min_width, 0.0)))
            .clicked()
        {
            *self.user_response = response;
            ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
        }
    }
    fn render(&mut self, ui: &mut egui::Ui) -> egui::Rect {
        egui::CentralPanel::default()
            .show(ui, |ui| {
                ui.heading("New SSH Request");
                ui.horizontal(|ui| {
                    ui.label("From Litterbox:");
                    ui.label(egui::RichText::new(self.lbx_name).strong());
                });

                if let Some(key_name) = self.key_name {
                    ui.horizontal(|ui| {
                        ui.label("Key:");
                        ui.label(egui::RichText::new(key_name).strong());
                    });
                }

                ui.add(
                    egui::Image::new(egui::include_image!("../../assets/cat.svg")).max_width(400.0),
                );
                ui.horizontal(|ui| {
                    ui.label("Request:");
                    ui.label(egui::RichText::new(self.user_request.to_string()).strong());
                });

                let col_w = ((ui.available_width() - ui.spacing().item_spacing.x) / 2.0).max(0.0);
                ui.horizontal(|ui| {
                    self.add_response_button(ui, "Approve", UserResponse::Approved, col_w);
                    self.add_response_button(ui, "Decline", UserResponse::Declined, col_w);
                });

                if self.user_request.supports_extended_approvals() {
                    ui.horizontal(|ui| {
                        self.add_response_button(
                            ui,
                            "Approve for 10s",
                            UserResponse::ApprovedFor10s,
                            col_w,
                        );
                        self.add_response_button(
                            ui,
                            "Approve for Session",
                            UserResponse::ApprovedForSession,
                            col_w,
                        );
                    });
                }

                ui.min_rect()
            })
            .inner
    }
}

impl eframe::App for ConfirmationDialog<'_> {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.render(ui);
    }
}

fn dialog_inner_size(user_request: UserRequest, has_key_name: bool) -> egui::Vec2 {
    let width = 296.0;
    let mut height = 374.0;
    if has_key_name {
        height += 21.0;
    }
    if user_request.supports_extended_approvals() {
        height += 26.0;
    }
    egui::vec2(width, height)
}

/// Ask the user to confirm a request (for internal use)
#[derive(Args, Debug, PartialEq, Eq)]
pub struct Command {
    /// The request that the user needs to confirm
    #[arg(long)]
    request: UserRequest,

    /// The name of the litterbox sending the request
    #[arg(long)]
    lbx_name: String,

    /// Optional name of the SSH key being used
    #[arg(long)]
    key_name: Option<String>,
}

/// Build the CLI arguments to invoke the internal `confirm` subcommand.
pub fn cli_args(request: UserRequest, lbx_name: &str, key_name: Option<&str>) -> Vec<String> {
    let mut args = vec![
        "confirm".to_owned(),
        "--request".to_owned(),
        request.to_string(),
        "--lbx-name".to_owned(),
        lbx_name.to_owned(),
    ];
    if let Some(key_name) = key_name {
        args.push("--key-name".to_owned());
        args.push(key_name.to_owned());
    }
    args
}

impl Command {
    pub fn run(self) -> Result<()> {
        let user_request = self.request;
        let mut native_options = eframe::NativeOptions::default();
        native_options.viewport.inner_size =
            Some(dialog_inner_size(user_request, self.key_name.is_some()));
        let mut user_response = UserResponse::Declined;

        let run_result = eframe::run_native(
            "Litterbox",
            native_options,
            Box::new(|cc| {
                egui_extras::install_image_loaders(&cc.egui_ctx);

                Ok(Box::new(ConfirmationDialog {
                    user_response: &mut user_response,
                    user_request: &user_request,
                    lbx_name: &self.lbx_name,
                    key_name: self.key_name.as_deref(),
                }))
            }),
        );

        if let Err(e) = run_result {
            eprintln!("Error running ConfirmationDialog: {:#?}", e);
        }

        // Response is read by the agent
        print!("{user_response}");

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn measure_layout(
        user_request: UserRequest,
        key_name: Option<&str>,
    ) -> (egui::Vec2, egui::Rect) {
        let size = dialog_inner_size(user_request, key_name.is_some());
        let ctx = egui::Context::default();
        egui_extras::install_image_loaders(&ctx);

        let mut user_response = UserResponse::Declined;
        let mut min_rect = egui::Rect::NOTHING;

        // Run a few frames so the SVG image loader resolves its intrinsic aspect ratio.
        for _ in 0..5 {
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, size)),
                ..Default::default()
            };
            let mut out = ctx.run_ui(input, |ui| {
                let mut dialog = ConfirmationDialog {
                    user_response: &mut user_response,
                    user_request: &user_request,
                    lbx_name: "agent",
                    key_name,
                };
                min_rect = dialog.render(ui);
            });
            out.textures_delta.clear();
        }

        (size, min_rect)
    }

    #[test]
    fn dialog_content_fits_within_inner_size() {
        for (req, key) in [
            (UserRequest::RequestKeys, None),
            (UserRequest::Sign, None),
            (UserRequest::Sign, Some("my-ssh-key")),
            (UserRequest::AddKeys, None),
        ] {
            let (size, rect) = measure_layout(req, key);
            assert!(
                rect.max.x <= size.x - 7.5,
                "horizontal overflow for {req:?} (key={key:?}): content max_x={} vs width={}",
                rect.max.x,
                size.x
            );
            assert!(
                rect.max.y <= size.y - 7.0,
                "vertical overflow for {req:?} (key={key:?}): content max_y={} vs height={}",
                rect.max.y,
                size.y
            );
            assert!(
                size.y - rect.max.y <= 16.0,
                "excess bottom whitespace for {req:?} (key={key:?}): content max_y={} vs height={}",
                rect.max.y,
                size.y
            );
        }
    }

    #[test]
    fn cli_args_round_trip_through_clap() {
        let with_key = cli_args(UserRequest::Sign, "dev", Some("my-key"));
        let arg_refs: Vec<&str> = with_key.iter().map(String::as_str).collect();
        let parsed: Command = crate::commands::parse_args_for_test("confirm", &arg_refs);
        assert_eq!(parsed.request, UserRequest::Sign);
        assert_eq!(parsed.lbx_name, "dev");
        assert_eq!(parsed.key_name.as_deref(), Some("my-key"));

        let without_key = cli_args(UserRequest::RequestKeys, "dev", None);
        let arg_refs: Vec<&str> = without_key.iter().map(String::as_str).collect();
        let parsed: Command = crate::commands::parse_args_for_test("confirm", &arg_refs);
        assert_eq!(parsed.request, UserRequest::RequestKeys);
        assert_eq!(parsed.lbx_name, "dev");
        assert_eq!(parsed.key_name, None);
    }
}
