import Foundation

/// Taking a vault off this Mac, with what the person decided about it so far.
///
/// Delete Vault moves the vault's files to the trash first. Remove from This Mac is for a vault
/// whose files are gone for good: it changes nothing where they were, and it stops if they are
/// there after all. Both stop with a question before anything is lost that only this Mac has.
public struct Removal: Identifiable, Sendable {
    public enum Kind: Sendable { case delete, remove }

    /// What is to happen with what is only on this Mac.
    public enum OnlyHere: Equatable, Sendable {
        case ask
        /// Copy it to this new folder. `restToo`: give up what the person saw and what has no
        /// contents to copy, such as an upload that did not finish.
        case save(URL, restToo: Bool)
        case discard
    }

    /// What LockTight has to know before it goes on. Nothing is gone yet.
    public enum Question: Sendable {
        case onlyHere(OnlyHereReply)
        /// Deleting: the newest file list is missing.
        case noList
        /// Removing: there are files, and only the vault's keys can tell whose they are.
        case passphrase
    }

    public enum Answer: Sendable {
        case done(RemovedReply?)
        case question(Question)
        case failed(LTError)
    }

    /// A new one for every question, so that each gets its own sheet.
    public private(set) var id = UUID()
    public let vault: VaultEntry
    public let kind: Kind
    public var passphrase: String?
    /// Removing: the person does not have it, or it would not help.
    public var withoutPassphrase: Bool
    /// Deleting: the person knows that the newest file list is missing.
    public var withoutList = false
    /// Removing: the person knows that LockTight is signed out of Google. So it cannot look whether
    /// the vault's files are still there.
    public var signedOut = false
    public var onlyHere = OnlyHere.ask
    public private(set) var question: Question?
    /// Why the last answer to the question did not work.
    public private(set) var problem: String?

    public init(_ kind: Kind, _ vault: VaultEntry, passphrase: String? = nil, withoutPassphrase: Bool = false) {
        self.kind = kind
        self.vault = vault
        self.passphrase = passphrase
        self.withoutPassphrase = withoutPassphrase
    }

    /// The same with a question for the person, or with what is wrong with the answer to the last.
    public func asking(_ question: Question?, problem: String? = nil) -> Removal {
        var r = self
        r.id = UUID()
        r.question = question
        r.problem = problem
        return r
    }

    /// What the command line tool is asked to do.
    public var arguments: [String] {
        var a = [kind == .delete ? "destroy" : "forget", "--yes"]
        if withoutList, kind == .delete { a.append("--without-list") }
        if passphrase == nil, withoutPassphrase, kind == .remove { a.append("--no-passphrase") }
        if signedOut, kind == .remove { a.append("--signed-out") }
        let discard = kind == .delete ? "--discard-unsent" : "--discard"
        switch onlyHere {
        case .ask: break
        case .save(let folder, let restToo):
            a += [kind == .delete ? "--save-unsent-to" : "--save-to", folder.path]
            if restToo { a.append(discard) }
        case .discard: a.append(discard)
        }
        return a
    }

    public func answer(_ r: CLIResult) -> Answer {
        switch r.status {
        case 0:
            return .done(r.decoded(RemovedReply.self))
        case CLIResult.onlyHereStatus:
            guard let u = r.decoded(OnlyHereReply.self) else { return .failed(r.failure) }
            return .question(.onlyHere(u))
        case CLIResult.fileListLostStatus where kind == .delete && !withoutList:
            return .question(.noList)
        case CLIResult.passphraseStatus where kind == .remove:
            return .question(.passphrase)
        default:
            return .failed(r.failure)
        }
    }
}

/// What is only on this Mac, and would be lost with the vault: Delete Vault and Remove from This Mac
/// answer with it instead of going on (exit status 7).
public struct OnlyHereReply: Codable, Equatable, Sendable {
    /// A change from Finder that was never uploaded.
    public struct Item: Codable, Equatable, Sendable {
        public var path: String
        public var what: String
        public var size: UInt64
        public var text: String
    }

    /// A file of the vault that is not in its storage any more, and that this Mac has all of.
    public struct File: Codable, Equatable, Sendable {
        public var path: String
        public var size: UInt64
    }

    /// A file that could not be copied.
    public struct Failure: Codable, Equatable, Sendable {
        public var path: String
        public var why: String
    }

    public var items: [Item]
    public var bytes: UInt64
    /// An upload stopped after it changed this Mac's list of files and before Drive got that list.
    public var unfinishedUpload: Bool
    /// Copies of all that can be copied are made and checked.
    public var saved: Bool
    /// The first of `fileCount` files.
    public var files: [File]
    public var fileCount: Int
    public var fileBytes: UInt64
    /// Files can be missing above, because this Mac's list of them is damaged.
    public var listDamaged: Bool
    /// The first of `failedCount` files.
    public var failed: [Failure]
    public var failedCount: Int

    /// Whether any of the changes has contents that can be copied.
    public var changesHaveFiles: Bool {
        items.contains { ["new", "edited", "unnamed", "new_folder", "new_link"].contains($0.what) }
    }
}

/// What Remove from This Mac did.
public struct RemovedReply: Codable, Equatable, Sendable {
    /// Finder changes and files of the vault that were copied.
    public var changes: Int
    public var files: Int
    /// Copies that have another name than in the vault.
    public var renamed: Int
}
