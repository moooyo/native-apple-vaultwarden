import AVFoundation
import UIKit
import VaultUI

/// Native camera QR code viewfinder controller for scanning `otpauth://` and `steam://`
/// two-factor authenticator keys on iOS and iPadOS.
///
/// Runs `AVCaptureSession` start/stop on a dedicated serial queue so the main actor never blocks,
/// validates scanned payloads strictly via `TOTPQRCodeDecoder.validateScannedPayload(_:)`,
/// and guarantees its completion callback executes exactly once across capture, cancel,
/// swipe-down dismissal, and external security teardown (lock/background).
@MainActor
final class IOSQRCodeScannerViewController: UIViewController,
    AVCaptureMetadataOutputObjectsDelegate,
    UIAdaptivePresentationControllerDelegate {

    private let captureQueue = DispatchQueue(label: "dev.moooyo.openvault.qr-scanner")
    private let captureSession = AVCaptureSession()
    private var previewLayer: AVCaptureVideoPreviewLayer?
    private var completion: ((Result<String?, Error>) -> Void)?
    private var hasCapturedValidCode = false
    private var isTorchOn = false

    private let statusPillLabel: UILabel = {
        let label = UILabel()
        label.font = .preferredFont(forTextStyle: .footnote)
        label.textColor = .white
        label.textAlignment = .center
        label.numberOfLines = 2
        label.translatesAutoresizingMaskIntoConstraints = false
        return label
    }()

    private let statusPillContainer: UIView = {
        let view = UIView()
        view.backgroundColor = UIColor.black.withAlphaComponent(0.72)
        view.layer.cornerRadius = 14
        view.layer.cornerCurve = .continuous
        view.translatesAutoresizingMaskIntoConstraints = false
        return view
    }()

    private let reticleView: UIView = {
        let view = UIView()
        view.backgroundColor = .clear
        view.layer.borderColor = UIColor.white.withAlphaComponent(0.9).cgColor
        view.layer.borderWidth = 2.5
        view.layer.cornerRadius = 20
        view.layer.cornerCurve = .continuous
        view.translatesAutoresizingMaskIntoConstraints = false
        view.isUserInteractionEnabled = false
        return view
    }()

    private lazy var torchButton: UIBarButtonItem = {
        UIBarButtonItem(
            image: UIImage(systemName: "flashlight.off.fill"),
            style: .plain,
            target: self,
            action: #selector(toggleTorch)
        )
    }()

    init(completion: @escaping (Result<String?, Error>) -> Void) {
        self.completion = completion
        super.init(nibName: nil, bundle: nil)
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) has not been implemented")
    }

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .black
        title = String(localized: "Scan QR Code")

        navigationItem.leftBarButtonItem = UIBarButtonItem(
            barButtonSystemItem: .cancel,
            target: self,
            action: #selector(handleCancel)
        )

        if let device = AVCaptureDevice.default(for: .video), device.hasTorch {
            torchButton.accessibilityLabel = String(localized: "Toggle Flashlight")
            navigationItem.rightBarButtonItem = torchButton
        }

        configureCaptureSession()
        configureOverlay()
    }

    override func viewDidLayoutSubviews() {
        super.viewDidLayoutSubviews()
        previewLayer?.frame = view.bounds
    }

    override func viewWillAppear(_ animated: Bool) {
        super.viewWillAppear(animated)
        startSession()
    }

    override func viewWillDisappear(_ animated: Bool) {
        super.viewWillDisappear(animated)
        stopSession()
    }

    /// Immediately stops the camera and dismisses the scanner (called on lock, background, or cancellation).
    func cancelAndDismiss() {
        stopSession()
        finish(.success(nil))
        if presentingViewController != nil {
            dismiss(animated: false)
        } else if navigationController?.presentingViewController != nil {
            navigationController?.dismiss(animated: false)
        }
    }

    func presentationControllerDidDismiss(_ presentationController: UIPresentationController) {
        stopSession()
        finish(.success(nil))
    }

    // MARK: - Capture Session Setup

    private func configureCaptureSession() {
        guard let videoDevice = AVCaptureDevice.default(for: .video) else {
            finish(.failure(TOTPQRCodeError.invalidImage))
            return
        }

        do {
            let input = try AVCaptureDeviceInput(device: videoDevice)
            guard captureSession.canAddInput(input) else {
                finish(.failure(TOTPQRCodeError.invalidImage))
                return
            }
            captureSession.addInput(input)

            let metadataOutput = AVCaptureMetadataOutput()
            guard captureSession.canAddOutput(metadataOutput) else {
                finish(.failure(TOTPQRCodeError.invalidImage))
                return
            }
            captureSession.addOutput(metadataOutput)
            metadataOutput.setMetadataObjectsDelegate(self, queue: DispatchQueue.main)
            if metadataOutput.availableMetadataObjectTypes.contains(.qr) {
                metadataOutput.metadataObjectTypes = [.qr]
            }

            let preview = AVCaptureVideoPreviewLayer(session: captureSession)
            preview.videoGravity = .resizeAspectFill
            preview.frame = view.bounds
            view.layer.addSublayer(preview)
            self.previewLayer = preview
        } catch {
            finish(.failure(error))
        }
    }

    private func configureOverlay() {
        view.addSubview(reticleView)
        statusPillContainer.addSubview(statusPillLabel)
        view.addSubview(statusPillContainer)

        statusPillLabel.text = String(localized: "Point the camera at an authenticator QR code.")

        NSLayoutConstraint.activate([
            reticleView.centerXAnchor.constraint(equalTo: view.centerXAnchor),
            reticleView.centerYAnchor.constraint(equalTo: view.centerYAnchor, constant: -24),
            reticleView.widthAnchor.constraint(equalToConstant: 240),
            reticleView.heightAnchor.constraint(equalToConstant: 240),

            statusPillLabel.topAnchor.constraint(equalTo: statusPillContainer.topAnchor, constant: 10),
            statusPillLabel.bottomAnchor.constraint(equalTo: statusPillContainer.bottomAnchor, constant: -10),
            statusPillLabel.leadingAnchor.constraint(equalTo: statusPillContainer.leadingAnchor, constant: 16),
            statusPillLabel.trailingAnchor.constraint(equalTo: statusPillContainer.trailingAnchor, constant: -16),

            statusPillContainer.topAnchor.constraint(equalTo: reticleView.bottomAnchor, constant: 28),
            statusPillContainer.centerXAnchor.constraint(equalTo: view.centerXAnchor),
            statusPillContainer.leadingAnchor.constraint(greaterThanOrEqualTo: view.safeAreaLayoutGuide.leadingAnchor, constant: 24),
            statusPillContainer.trailingAnchor.constraint(lessThanOrEqualTo: view.safeAreaLayoutGuide.trailingAnchor, constant: -24),
        ])
    }

    private func startSession() {
        let session = captureSession
        captureQueue.async {
            if !session.isRunning {
                session.startRunning()
            }
        }
    }

    private func stopSession() {
        setTorch(enabled: false)
        let session = captureSession
        captureQueue.async {
            if session.isRunning {
                session.stopRunning()
            }
        }
    }

    // MARK: - Actions

    @objc private func handleCancel() {
        stopSession()
        let dismissTarget = navigationController ?? self
        dismissTarget.dismiss(animated: true) { [weak self] in
            self?.finish(.success(nil))
        }
    }

    @objc private func toggleTorch() {
        setTorch(enabled: !isTorchOn)
    }

    private func setTorch(enabled: Bool) {
        guard let device = AVCaptureDevice.default(for: .video), device.hasTorch else {
            return
        }
        do {
            try device.lockForConfiguration()
            defer { device.unlockForConfiguration() }
            if enabled && device.isTorchModeSupported(.on) {
                try device.setTorchModeOn(level: AVCaptureDevice.maxAvailableTorchLevel)
                isTorchOn = true
                torchButton.image = UIImage(systemName: "flashlight.on.fill")
            } else {
                device.torchMode = .off
                isTorchOn = false
                torchButton.image = UIImage(systemName: "flashlight.off.fill")
            }
        } catch {
            // Best-effort torch toggle; ignore transient hardware lock errors.
        }
    }

    // MARK: - AVCaptureMetadataOutputObjectsDelegate

    nonisolated func metadataOutput(
        _ output: AVCaptureMetadataOutput,
        didOutput metadataObjects: [AVMetadataObject],
        from connection: AVCaptureConnection
    ) {
        let rawValues = metadataObjects
            .compactMap { $0 as? AVMetadataMachineReadableCodeObject }
            .filter { $0.type == .qr }
            .compactMap(\.stringValue)
        guard !rawValues.isEmpty else { return }

        Task { @MainActor [weak self] in
            self?.handleScannedPayloads(rawValues)
        }
    }

    private func handleScannedPayloads(_ payloads: [String]) {
        guard !hasCapturedValidCode else { return }

        var lastError: Error?
        for payload in payloads {
            do {
                let (uri, _) = try TOTPQRCodeDecoder.validateScannedPayload(payload)
                hasCapturedValidCode = true
                let feedback = UINotificationFeedbackGenerator()
                feedback.notificationOccurred(.success)
                stopSession()
                let dismissTarget = navigationController ?? self
                dismissTarget.dismiss(animated: true) { [weak self] in
                    self?.finish(.success(uri))
                }
                return
            } catch {
                lastError = error
            }
        }

        if let lastError {
            statusPillLabel.text = lastError.localizedDescription
            reticleView.layer.borderColor = UIColor.systemOrange.cgColor
        }
    }

    private func finish(_ result: Result<String?, Error>) {
        guard let completion else { return }
        self.completion = nil
        completion(result)
    }
}
