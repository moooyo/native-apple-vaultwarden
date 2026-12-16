@preconcurrency import AuthenticationServices
import os
import SwiftUI
import VaultPrimitives
import VaultAutoFillEngine

#if canImport(UIKit)
import UIKit
typealias PlatformHostingController = UIHostingController
#elseif canImport(AppKit)
import AppKit
typealias PlatformHostingController = NSHostingController
#endif

/// Tracks interactive, debounced search, and non-UI background tasks independently so a
/// background callback (`report*`, conditional passkey upgrade, draft password save) can
/// never cancel an active interactive UI request, while teardown (`viewDidDisappear` / `deinit`)
/// cancels all tracked tasks cleanly.
final class AutoFillTaskTracker: Sendable {
    private struct State {
        var interactive: (id: UUID, task: Task<Void, Never>)?
        var search: (id: UUID, task: Task<Void, Never>)?
        var background: [UUID: Task<Void, Never>] = [:]
    }

    private let state = OSAllocatedUnfairLock(initialState: State())

    func runInteractive(_ operation: @escaping @MainActor () async -> Void) {
        let id = UUID()
        let cancelled: [Task<Void, Never>] = state.withLock { state in
            var toCancel: [Task<Void, Never>] = []
            if let priorSearch = state.search {
                toCancel.append(priorSearch.task)
                state.search = nil
            }
            if let priorInteractive = state.interactive {
                toCancel.append(priorInteractive.task)
            }
            let task = Task { @MainActor [weak self] in
                defer { self?.clearInteractive(id: id) }
                await operation()
            }
            state.interactive = (id: id, task: task)
            return toCancel
        }
        for task in cancelled {
            task.cancel()
        }
    }

    func runAwaitedInteractive<T: Sendable>(
        _ operation: @escaping @MainActor () async throws -> T
    ) async throws -> T {
        try Task.checkCancellation()
        let id = UUID()
        let workTask = Task<T, Error> { @MainActor in
            try await operation()
        }
        let wrapper = Task<Void, Never> { [weak self] in
            defer { self?.clearInteractive(id: id) }
            await withTaskCancellationHandler {
                _ = try? await workTask.value
            } onCancel: {
                workTask.cancel()
            }
        }
        let cancelled: [Task<Void, Never>] = state.withLock { state in
            var toCancel: [Task<Void, Never>] = []
            if let priorSearch = state.search {
                toCancel.append(priorSearch.task)
                state.search = nil
            }
            if let priorInteractive = state.interactive {
                toCancel.append(priorInteractive.task)
            }
            state.interactive = (id: id, task: wrapper)
            return toCancel
        }
        for task in cancelled {
            task.cancel()
        }
        return try await withTaskCancellationHandler {
            try await workTask.value
        } onCancel: {
            wrapper.cancel()
            workTask.cancel()
        }
    }

    func runSearch(_ operation: @escaping @MainActor () async -> Void) {
        let id = UUID()
        let priorSearch: Task<Void, Never>? = state.withLock { state in
            let existing = state.search?.task
            let task = Task { @MainActor [weak self] in
                defer { self?.clearSearch(id: id) }
                await operation()
            }
            state.search = (id: id, task: task)
            return existing
        }
        priorSearch?.cancel()
    }

    func runBackground(
        priority: TaskPriority = .userInitiated,
        _ operation: @escaping @Sendable () async -> Void
    ) {
        let id = UUID()
        state.withLock { state in
            let task = Task(priority: priority) { [weak self] in
                defer { self?.clearBackground(id: id) }
                await operation()
            }
            state.background[id] = task
        }
    }

    func cancelAll() {
        let tasks: [Task<Void, Never>] = state.withLock { state in
            var all: [Task<Void, Never>] = []
            if let interactive = state.interactive {
                all.append(interactive.task)
                state.interactive = nil
            }
            if let search = state.search {
                all.append(search.task)
                state.search = nil
            }
            if !state.background.isEmpty {
                all.append(contentsOf: state.background.values)
                state.background.removeAll()
            }
            return all
        }
        for task in tasks {
            task.cancel()
        }
    }

    private func clearInteractive(id: UUID) {
        state.withLock { state in
            if state.interactive?.id == id {
                state.interactive = nil
            }
        }
    }

    private func clearSearch(id: UUID) {
        state.withLock { state in
            if state.search?.id == id {
                state.search = nil
            }
        }
    }

    private func clearBackground(id: UUID) {
        state.withLock { state in
            _ = state.background.removeValue(forKey: id)
        }
    }
}

/// Narrow host interface bridging focused AutoFill coordinators to `CredentialProviderViewController`
/// while guaranteeing `environment.lockAndReset()` runs before every extension completion or cancel.
@MainActor
protocol AutoFillExtensionHost: AnyObject, Sendable {
    var environment: AutoFillExtensionEnvironment { get }
    var taskTracker: AutoFillTaskTracker { get }

    func presentPickerRootView(_ rootView: AutoFillPickerContainerView)
    func completePasswordRequest(with credential: ASPasswordCredential) async
    func completePasskeyAssertionRequest(with credential: ASPasskeyAssertionCredential) async
    func completeOneTimeCodeRequest(with credential: ASOneTimeCodeCredential) async
    func completePasskeyRegistrationRequest(with credential: ASPasskeyRegistrationCredential) async
    func cancelRequest(withCode code: ASExtensionError.Code) async
    func cancelRequest(for error: Error) async

    #if os(iOS)
    func presentAuxiliaryView<V: View>(_ rootView: V)
    func completeTextInsertRequest(with text: String) async
    @available(iOS 26.2, *)
    func completeGeneratePasswordRequest(results: [ASGeneratedPassword]) async
    @available(iOS 26.2, *)
    func completeSavePasswordRequest() async
    #endif
}

/// Thin unified `ASCredentialProviderViewController` shell shared across iOS/iPadOS and macOS.
/// Manages hosting controller lifecycle, memory warnings, task cancellation, and routes all
/// `AuthenticationServices` callbacks to focused single-responsibility coordinators.
@MainActor
final class CredentialProviderViewController: ASCredentialProviderViewController, AutoFillExtensionHost {
    let environment = AutoFillExtensionEnvironment()
    let taskTracker = AutoFillTaskTracker()

    private var hostingController: PlatformHostingController<AutoFillPickerContainerView>?
    #if os(iOS)
    private var auxiliaryHostingController: UIViewController?
    #endif

    private lazy var directFillCoordinator = AutoFillDirectFillCoordinator(host: self)
    private lazy var passkeyCoordinator = AutoFillPasskeyCoordinator(host: self)
    private lazy var credentialUpdateCoordinator = AutoFillCredentialUpdateCoordinator(host: self)
    private lazy var pickerCoordinator = AutoFillPickerCoordinator(
        host: self,
        directFillCoordinator: directFillCoordinator
    )
    #if os(iOS)
    private var createdSaveAndTextInsertCoordinator: AutoFillSaveAndTextInsertCoordinator?
    private var saveAndTextInsertCoordinator: AutoFillSaveAndTextInsertCoordinator {
        if let createdSaveAndTextInsertCoordinator {
            return createdSaveAndTextInsertCoordinator
        }
        let coordinator = AutoFillSaveAndTextInsertCoordinator(
            host: self,
            pickerCoordinator: pickerCoordinator
        )
        createdSaveAndTextInsertCoordinator = coordinator
        return coordinator
    }
    #endif

    deinit {
        taskTracker.cancelAll()
    }

    // MARK: - Platform View Lifecycle

    #if canImport(UIKit)
    override func viewDidDisappear(_ animated: Bool) {
        super.viewDidDisappear(animated)
        #if os(iOS)
        createdSaveAndTextInsertCoordinator?.invalidateTextInsert()
        #endif
        taskTracker.cancelAll()
        let env = environment
        Task { await env.lockAndReset() }
    }

    override func didReceiveMemoryWarning() {
        super.didReceiveMemoryWarning()
        let env = environment
        if viewIfLoaded?.window != nil {
            Task { await env.handleMemoryWarning() }
        } else {
            #if os(iOS)
            createdSaveAndTextInsertCoordinator?.invalidateTextInsert()
            #endif
            taskTracker.cancelAll()
            Task { await env.lockAndReset() }
        }
    }
    #elseif canImport(AppKit)
    override func loadView() {
        let preferred = NSSize(width: 420, height: 480)
        self.preferredContentSize = preferred
        self.view = NSView(frame: NSRect(origin: .zero, size: preferred))
    }

    override func viewDidDisappear() {
        super.viewDidDisappear()
        taskTracker.cancelAll()
        let env = environment
        Task { await env.lockAndReset() }
    }
    #endif

    // MARK: - Direct QuickType AutoFill Routing

    override func provideCredentialWithoutUserInteraction(
        for credentialRequest: any ASCredentialRequest
    ) {
        directFillCoordinator.provideCredentialWithoutUserInteraction(for: credentialRequest)
    }

    override func prepareInterfaceToProvideCredential(
        for credentialRequest: any ASCredentialRequest
    ) {
        directFillCoordinator.prepareInterfaceToProvideCredential(for: credentialRequest)
    }

    // MARK: - Passkey Registration Routing

    override func prepareInterface(
        forPasskeyRegistration registrationRequest: any ASCredentialRequest
    ) {
        passkeyCoordinator.prepareInterface(forPasskeyRegistration: registrationRequest)
    }

    override func performWithoutUserInteractionIfPossible(
        passkeyRegistration registrationRequest: ASPasskeyCredentialRequest
    ) {
        passkeyCoordinator.performWithoutUserInteractionIfPossible(
            passkeyRegistration: registrationRequest
        )
    }

    // MARK: - Relying-Party Credential Update Reports Routing

    override func reportPublicKeyCredentialUpdate(
        forRelyingParty relyingParty: String,
        userHandle: Data,
        newName: String
    ) {
        credentialUpdateCoordinator.reportPublicKeyCredentialUpdate(
            forRelyingParty: relyingParty,
            userHandle: userHandle,
            newName: newName
        )
    }

    override func reportUnknownPublicKeyCredential(
        forRelyingParty relyingParty: String,
        credentialID: Data
    ) {
        credentialUpdateCoordinator.reportUnknownPublicKeyCredential(
            forRelyingParty: relyingParty,
            credentialID: credentialID
        )
    }

    override func reportAllAcceptedPublicKeyCredentials(
        forRelyingParty relyingParty: String,
        userHandle: Data,
        acceptedCredentialIDs: [Data]
    ) {
        credentialUpdateCoordinator.reportAllAcceptedPublicKeyCredentials(
            forRelyingParty: relyingParty,
            userHandle: userHandle,
            acceptedCredentialIDs: acceptedCredentialIDs
        )
    }

    override func reportUnusedPasswordCredential(
        forDomain domain: String,
        userName: String
    ) {
        credentialUpdateCoordinator.reportUnusedPasswordCredential(
            forDomain: domain,
            userName: userName
        )
    }

    // MARK: - Manual Credential Picker Routing

    override func prepareCredentialList(
        for serviceIdentifiers: [ASCredentialServiceIdentifier]
    ) {
        pickerCoordinator.prepareCredentialList(for: serviceIdentifiers)
    }

    override func prepareCredentialList(
        for serviceIdentifiers: [ASCredentialServiceIdentifier],
        requestParameters: ASPasskeyCredentialRequestParameters
    ) {
        pickerCoordinator.prepareCredentialList(
            for: serviceIdentifiers,
            requestParameters: requestParameters
        )
    }

    override func prepareOneTimeCodeCredentialList(
        for serviceIdentifiers: [ASCredentialServiceIdentifier]
    ) {
        pickerCoordinator.prepareOneTimeCodeCredentialList(for: serviceIdentifiers)
    }

    // MARK: - iOS Text-to-Insert, Generate Password & Save Password Routing

    #if os(iOS)
    override func prepareInterfaceForUserChoosingTextToInsert() {
        saveAndTextInsertCoordinator.prepareInterfaceForUserChoosingTextToInsert()
    }

    @available(iOS 26.2, *)
    override func performWithoutUserInteraction(
        generatePasswordsRequest: ASGeneratePasswordsRequest
    ) {
        saveAndTextInsertCoordinator.performWithoutUserInteraction(
            generatePasswordsRequest: generatePasswordsRequest
        )
    }

    @available(iOS 26.2, *)
    override func prepareInterface(
        for generatePasswordsRequest: ASGeneratePasswordsRequest
    ) {
        saveAndTextInsertCoordinator.prepareInterface(for: generatePasswordsRequest)
    }

    @available(iOS 26.2, *)
    override func performWithoutUserInteractionIfPossible(
        savePasswordRequest: ASSavePasswordRequest
    ) {
        saveAndTextInsertCoordinator.performWithoutUserInteractionIfPossible(
            savePasswordRequest: savePasswordRequest
        )
    }

    @available(iOS 26.2, *)
    override func prepareInterface(
        for savePasswordRequest: ASSavePasswordRequest
    ) {
        saveAndTextInsertCoordinator.prepareInterface(for: savePasswordRequest)
    }
    #endif

    // MARK: - AutoFillExtensionHost (Presentation & Safe Completion)

    func presentPickerRootView(_ rootView: AutoFillPickerContainerView) {
        if let hostingController {
            hostingController.rootView = rootView
            return
        }

        let host = PlatformHostingController(rootView: rootView)
        #if os(iOS)
        clearAuxiliaryHostingController()
        #endif
        addChild(host)
        host.view.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(host.view)
        NSLayoutConstraint.activate([
            host.view.topAnchor.constraint(equalTo: view.topAnchor),
            host.view.bottomAnchor.constraint(equalTo: view.bottomAnchor),
            host.view.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            host.view.trailingAnchor.constraint(equalTo: view.trailingAnchor),
        ])
        #if canImport(UIKit)
        host.didMove(toParent: self)
        #endif
        self.hostingController = host
    }

    func completePasswordRequest(with credential: ASPasswordCredential) async {
        await environment.lockAndReset()
        extensionContext.completeRequest(withSelectedCredential: credential, completionHandler: nil)
    }

    func completePasskeyAssertionRequest(with credential: ASPasskeyAssertionCredential) async {
        await environment.lockAndReset()
        extensionContext.completeAssertionRequest(using: credential, completionHandler: nil)
    }

    func completeOneTimeCodeRequest(with credential: ASOneTimeCodeCredential) async {
        await environment.lockAndReset()
        extensionContext.completeOneTimeCodeRequest(using: credential, completionHandler: nil)
    }

    func completePasskeyRegistrationRequest(with credential: ASPasskeyRegistrationCredential) async {
        await environment.lockAndReset()
        await extensionContext.completeRegistrationRequest(using: credential)
    }

    func cancelRequest(withCode code: ASExtensionError.Code) async {
        #if os(iOS)
        createdSaveAndTextInsertCoordinator?.invalidateTextInsert()
        #endif
        await environment.lockAndReset()
        extensionContext.cancelRequest(withError: NSError(
            domain: ASExtensionErrorDomain,
            code: code.rawValue
        ))
    }

    func cancelRequest(for error: Error) async {
        let code: ASExtensionError.Code
        if let readerError = error as? VaultReaderError {
            switch readerError {
            case .userCanceled:
                code = .userCanceled
            case .biometricUnavailable, .biometricInvalidated, .locked:
                code = .userInteractionRequired
            case .notFound, .invalidRecordIdentifier:
                code = .credentialIdentityNotFound
            case .excludedCredentialExists:
                code = .matchedExcludedCredential
            default:
                code = .failed
            }
        } else {
            code = .failed
        }
        await cancelRequest(withCode: code)
    }

    #if os(iOS)
    func presentAuxiliaryView<V: View>(_ rootView: V) {
        if let hostingController {
            hostingController.willMove(toParent: nil)
            hostingController.view.removeFromSuperview()
            hostingController.removeFromParent()
            self.hostingController = nil
        }
        clearAuxiliaryHostingController()

        let host = UIHostingController(rootView: rootView)
        addChild(host)
        host.view.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(host.view)
        NSLayoutConstraint.activate([
            host.view.topAnchor.constraint(equalTo: view.topAnchor),
            host.view.bottomAnchor.constraint(equalTo: view.bottomAnchor),
            host.view.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            host.view.trailingAnchor.constraint(equalTo: view.trailingAnchor),
        ])
        host.didMove(toParent: self)
        auxiliaryHostingController = host
    }

    func completeTextInsertRequest(with text: String) async {
        createdSaveAndTextInsertCoordinator?.invalidateTextInsert()
        await environment.lockAndReset()
        extensionContext.completeRequest(withTextToInsert: text, completionHandler: nil)
    }

    @available(iOS 26.2, *)
    func completeGeneratePasswordRequest(results: [ASGeneratedPassword]) async {
        await environment.lockAndReset()
        extensionContext.completeGeneratePasswordRequest(results: results, completionHandler: nil)
    }

    @available(iOS 26.2, *)
    func completeSavePasswordRequest() async {
        await environment.lockAndReset()
        extensionContext.completeSavePasswordRequest(completionHandler: nil)
    }

    private func clearAuxiliaryHostingController() {
        guard let auxiliaryHostingController else { return }
        auxiliaryHostingController.willMove(toParent: nil)
        auxiliaryHostingController.view.removeFromSuperview()
        auxiliaryHostingController.removeFromParent()
        self.auxiliaryHostingController = nil
    }
    #endif
}
