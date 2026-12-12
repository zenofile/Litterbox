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

impl eframe::App for ConfirmationDialog<'_> {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        egui::CentralPanel::default().show(ui, |ui| {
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
                egui::Image::new(egui::include_image!("../../assets/cat.svg"))
                    .max_width(270.0)
                    .max_height(240.0),
            );
            ui.horizontal(|ui| {
                ui.label("Request:");
                ui.label(egui::RichText::new(self.user_request.to_string()).strong());
            });

            ui.horizontal_wrapped(|ui| {
                if ui.button("Approve").clicked() {
                    *self.user_response = UserResponse::Approved;
                    ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
                }

                if ui.button("Decline").clicked() {
                    *self.user_response = UserResponse::Declined;
                    ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
                }

                let may_approve_for_10s = *self.user_request == UserRequest::Sign;
                if may_approve_for_10s && ui.button("Approve for 10s").clicked() {
                    *self.user_response = UserResponse::ApprovedFor10s;
                    ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
                }

                let may_approve_for_session = matches!(
                    *self.user_request,
                    UserRequest::RequestKeys | UserRequest::Sign
                );
                if may_approve_for_session && ui.button("Approve for Session").clicked() {
                    *self.user_response = UserResponse::ApprovedForSession;
                    ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
                }
            });
        });
    }
}

/// Ask the user to confirm a request (for internal use)
#[derive(Args, Debug)]
pub struct Command {
    /// The request that the user needs to confirm
    #[arg(long)]
    request: String,

    /// The name of the litterbox sending the request
    #[arg(long)]
    lbx_name: String,

    /// Optional name of the SSH key being used
    #[arg(long)]
    key_name: Option<String>,
}

impl Command {
    pub fn run(self) -> Result<()> {
        let mut native_options = eframe::NativeOptions::default();
        native_options.viewport.inner_size = Some((360.0, 400.0).into());

        let user_request = self
            .request
            .parse()
            .expect("User request input should be valid.");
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
