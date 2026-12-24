import AppKit
import LockTightKit
import SwiftUI

// A vault takes no files until someone has shown on this Mac that they have its recovery words.
// The setup pages do that for a new vault. These are for one that an older version of LockTight made.

/// Asks once for the open vault's recovery words, or makes new ones.
struct KitCard: View {
    @Environment(AppModel.self) private var model
    @State private var entering = false
    @State private var making = false
    @State private var working = false

    var body: some View {
        Card("Show LockTight your recovery words once", symbol: "key.fill", tint: .peach) {
            VStack(alignment: .leading, spacing: 8) {
                Text("They are the only way to open this vault on another Mac. This Mac has no record that you have them, so the vault takes no files until you enter them. You can open and copy your files as usual.")
                    .fixedSize(horizontal: false, vertical: true)
                HStack {
                    if working { ProgressView().controlSize(.small) }
                    Spacer()
                    Button("I Don't Have Them…") { making = true }
                    Button("Enter My Words…") { entering = true }
                        .buttonStyle(.borderedProminent)
                }
                .disabled(working || model.jobRunning)
            }
        }
        .sheet(isPresented: $entering) { KitCheckSheet(shown: $entering) }
        .confirmationDialog("Make new recovery words?", isPresented: $making) {
            Button("Make New Words") {
                working = true
                Task {
                    await model.newWordsForOpenVault()
                    working = false
                }
            }
        } message: {
            Text("LockTight shows you 24 new words and asks for three of them. The earlier words go on working until you have confirmed the new ones. Then LockTight makes them stop, and tells you if it cannot confirm that. Your files stay as they are.")
        }
    }
}

/// The words, typed or from the kit's text file.
struct KitCheckSheet: View {
    @Environment(AppModel.self) private var model
    @Binding var shown: Bool
    @State private var text = ""
    @State private var failed: String?
    @State private var working = false

    var words: [String] { RecoveryKit.cleanWords(text) }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 10) {
                TintIcon(symbol: "key.fill", tint: .peach, size: 30)
                Text("Enter your 24 recovery words").font(.title3.weight(.semibold))
            }
            Text("LockTight checks that these words open your vault. It does not keep them.")
                .fixedSize(horizontal: false, vertical: true)
            TextEditor(text: $text)
                .font(.body.monospaced())
                .frame(height: 96)
                .overlay(RoundedRectangle(cornerRadius: 6).stroke(.quaternary))
                .disabled(working)
            HStack {
                Text("\(words.count) of 24 words").font(.caption)
                    .foregroundStyle(words.count == 24 ? .green : .secondary)
                Spacer()
                Button("Import Text File…", action: importFile).disabled(working)
            }
            if let f = failed {
                Label(f, systemImage: "exclamationmark.triangle.fill")
                    .foregroundStyle(Tint.rose.base)
                    .fixedSize(horizontal: false, vertical: true)
            }
            HStack {
                if working {
                    ProgressView().controlSize(.small)
                    Text("Checking…").foregroundStyle(.secondary)
                }
                Spacer()
                Button("Cancel") { shown = false }
                    .keyboardShortcut(.cancelAction)
                Button("Check My Words") { Task { await check() } }
                    .buttonStyle(.borderedProminent)
                    .keyboardShortcut(.defaultAction)
                    .disabled(working || words.count != 24)
            }
        }
        .padding(22)
        .frame(width: 520)
        .onDisappear { text = "" }
    }

    func check() async {
        working = true
        defer { working = false }
        failed = nil
        do {
            let r = try await model.confirmWords(words.joined(separator: " "))
            shown = false
            model.show(r, "Your recovery words open this vault. It takes files now.")
        } catch {
            failed = error.localizedDescription
        }
    }

    func importFile() {
        do {
            if let kit = try pickKitFile() { text = kit.words.joined(separator: " ") }
        } catch {
            failed = error.localizedDescription
        }
    }
}

/// Lets the person choose their recovery kit's text file, and reads the words from it.
@MainActor
func pickKitFile() throws -> (words: [String], url: URL)? {
    let panel = NSOpenPanel()
    panel.title = "Import Recovery Kit"
    panel.message = "Choose your recovery kit text file (LockTight Recovery Kit.txt)."
    panel.allowedContentTypes = [.plainText, .text]
    panel.allowsMultipleSelection = false
    panel.canChooseDirectories = false
    guard panel.runModal() == .OK, let url = panel.url else { return nil }
    let text = try String(contentsOf: url, encoding: .utf8)
    return (try RecoveryKit.wordsFromKitText(text), url)
}
