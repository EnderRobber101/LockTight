import SwiftUI

/// The pages of Google's console that setting up LockTight needs.
enum GooglePages {
    static let personal = URL(string: "https://console.cloud.google.com/auth/overview/personal")!
    static let driveAPI = URL(string: "https://console.cloud.google.com/apis/library/drive.googleapis.com")!
    static let newProject = URL(string: "https://console.cloud.google.com/projectcreate")!
    static let consent = URL(string: "https://console.cloud.google.com/auth/overview")!
    static let audience = URL(string: "https://console.cloud.google.com/auth/audience")!
    static let clients = URL(string: "https://console.cloud.google.com/auth/clients")!
}

/// One numbered step, with the button that belongs to it.
struct GuideStep<Action: View>: View {
    let number: Int
    let title: String
    let text: String
    @ViewBuilder var action: Action

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            Text("\(number)")
                .font(.callout.weight(.bold))
                .foregroundStyle(.white)
                .frame(width: 24, height: 24)
                .background(Circle().fill(Tint.sky.base))
                .accessibilityLabel("Step \(number)")
            VStack(alignment: .leading, spacing: 6) {
                Text(title).font(.headline)
                Text(text)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                action
            }
            Spacer(minLength: 0)
        }
    }
}

/// How to make the Google Cloud project LockTight signs in with. docs/SETUP.md and
/// docs/GOOGLE_OAUTH_SETUP.md say the same at more length: keep the three in step.
struct GoogleGuide: View {
    let chooseFile: () -> Void
    @State var showsOtherWay = false

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("LockTight signs in to Google through a small Google Cloud project that belongs to you, so nobody else sits in between. It is free, takes about 5 minutes, and you do it once.")
                .fixedSize(horizontal: false, vertical: true)
            Label("Already use LockTight on another Mac? Skip to step 4 and choose the same file. With a file from a new project, LockTight cannot see your existing vault.",
                  systemImage: "info.circle.fill")
                .foregroundStyle(Tint.sky.base)
                .fixedSize(horizontal: false, vertical: true)
            Card(tint: .sky) {
                VStack(alignment: .leading, spacing: 16) {
                    GuideStep(number: 1, title: "Create your Google project",
                              text: "Sign in with the Google account whose Drive you want to use. Choose Desktop app, agree to Google's terms, and click Continue.") {
                        Link("Open Google's Setup Page", destination: GooglePages.personal).buttonStyle(.bordered)
                    }
                    GuideStep(number: 2, title: "Download the file",
                              text: "Click Download JSON before you close Google's window, because Google offers it only once. Keep a copy with your recovery kit: every Mac you use needs this file.") {
                        EmptyView()
                    }
                    GuideStep(number: 3, title: "Turn on Google Drive",
                              text: "Check that your new project is selected at the top of the page (Google names it personal-mode-app). Then click Enable.") {
                        Link("Open the Google Drive API Page", destination: GooglePages.driveAPI).buttonStyle(.bordered)
                    }
                    GuideStep(number: 4, title: "Choose the file and sign in",
                              text: "The file's name starts with client_secret. Your browser then asks whether LockTight may use Google Drive. Use the same Google account.") {
                        Button("Choose File…", action: chooseFile).buttonStyle(.borderedProminent)
                    }
                }
            }
            DisclosureGroup("If Google's setup page does not work for you", isExpanded: $showsOtherWay) {
                otherWay.padding(.top, 6)
            }
        }
        .frame(maxWidth: 620, alignment: .leading)
    }

    /// An ordinary project: more steps, and Google ends the sign-in every 7 days in Testing.
    var otherWay: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Make an ordinary project instead. It takes about 10 minutes, and Google then asks you to sign in again every 7 days.")
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            line("Create a project with any name.", "New Project", GooglePages.newProject)
            line("Turn on the Google Drive API for it.", "Drive API", GooglePages.driveAPI)
            line("Click Get Started, enter a name and your email, and choose External.", "Google Auth Platform", GooglePages.consent)
            line("Under Test users, add your own Google address.", "Audience", GooglePages.audience)
            line("Create a client of the type Desktop app and download its JSON file. Then do step 4 above.", "Clients", GooglePages.clients)
        }
    }

    func line(_ text: String, _ page: String, _ url: URL) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            Text("•").foregroundStyle(.secondary)
            Text(text).fixedSize(horizontal: false, vertical: true)
            Link(page, destination: url)
            Spacer(minLength: 0)
        }
    }
}

/// Signed in, but the project cannot use Google Drive yet: step 3 was skipped.
struct DriveAPIOffCard: View {
    let checking: Bool
    let checkAgain: () -> Void

    var body: some View {
        Card("One step is left", symbol: "exclamationmark", tint: .peach) {
            Text("You are signed in, but Google Drive is not turned on for your Google Cloud project yet. Open the page, check that the right project is selected at the top, and click Enable. It can take a minute until it works.")
                .fixedSize(horizontal: false, vertical: true)
            HStack(spacing: 8) {
                Link("Open the Google Drive API Page", destination: GooglePages.driveAPI).buttonStyle(.bordered)
                Button("Check Again", action: checkAgain)
                    .buttonStyle(.borderedProminent)
                    .disabled(checking)
                if checking { ProgressView().controlSize(.small) }
            }
        }
        .frame(maxWidth: 620)
    }
}
