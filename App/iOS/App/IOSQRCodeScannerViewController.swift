import UIKit
import VaultUI
import VisionKit

/// Native VisionKit `DataScannerViewController` wrapper for scanning `otpauth://` and `steam://`
/// two-factor authenticator QR codes on iOS 26 and iPadOS 26.
///
/// Replaces manual `AVCaptureSession` rotation and reticle plumbing with Apple's native live
/// barcode scanner while guaranteeing its completion callback fires exactly once across capture,
/// cancel, swipe-down dismissal, and external security teardown (lock/background).
@MainActor
final class IOSQRCodeScannerViewController: UIViewController,
    DataScannerViewControllerDelegate,
    UIAdaptivePresentationControllerDelegate {

    private var scannerController: DataScannerViewController?
    private var completion: ((Result<String?, Error>) -> Void)?
    private var hasCapturedValidCode = false
    private var pendingSetupFailure: Error?

    private let statusLabel: UILabel = {
        let label = UILabel()
        label.font = .preferredFont(forTextStyle: .footnote)
        label.textColor = .white
        label.textAlignment = .center
        label.numberOfLines = 2
        label.translatesAutoresizingMaskIntoConstraints = false
        return label
    }()

    private let statusPill: UIView = {
        let view = UIView()
        view.backgroundColor = UIColor.black.withAlphaComponent(0.72)
        view.layer.cornerRadius = 14
        view.layer.cornerCurve = .continuous
        view.translatesAutoresizingMaskIntoConstraints = false
        return view
    }()

    init(completion: @escaping (Result<String?, Error>) -> Void) {
        self.completion = completion
        super.init(nibName: nil, bundle: nil)
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) has not been implemented")
    }

    isolated deinit {
        if let pending = completion {
            completion = nil
            pending(.success(nil))
        }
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

        guard DataScannerViewController.isSupported, DataScannerViewController.isAvailable else {
            pendingSetupFailure = TOTPQRCodeError.noQRCodeFound
            return
        }

        let scanner = DataScannerViewController(
            recognizedDataTypes: [.barcode(symbologies: [.qr])],
            qualityLevel: .balanced,
            recognizesMultipleItems: false,
            isHighFrameRateTrackingEnabled: false,
            isPinchToZoomEnabled: true,
            isGuidanceEnabled: true,
            isHighlightingEnabled: true
        )
        scanner.delegate = self
        addChild(scanner)
        scanner.view.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(scanner.view)
        NSLayoutConstraint.activate([
            scanner.view.topAnchor.constraint(equalTo: view.topAnchor),
            scanner.view.bottomAnchor.constraint(equalTo: view.bottomAnchor),
            scanner.view.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            scanner.view.trailingAnchor.constraint(equalTo: view.trailingAnchor),
        ])
        scanner.didMove(toParent: self)
        scannerController = scanner

        statusLabel.text = String(localized: "Point the camera at an authenticator QR code.")
        statusPill.addSubview(statusLabel)
        view.addSubview(statusPill)
        NSLayoutConstraint.activate([
            statusLabel.topAnchor.constraint(equalTo: statusPill.topAnchor, constant: 10),
            statusLabel.bottomAnchor.constraint(equalTo: statusPill.bottomAnchor, constant: -10),
            statusLabel.leadingAnchor.constraint(equalTo: statusPill.leadingAnchor, constant: 14),
            statusLabel.trailingAnchor.constraint(equalTo: statusPill.trailingAnchor, constant: -14),
            statusPill.centerXAnchor.constraint(equalTo: view.centerXAnchor),
            statusPill.bottomAnchor.constraint(equalTo: view.safeAreaLayoutGuide.bottomAnchor, constant: -24),
            statusPill.widthAnchor.constraint(lessThanOrEqualTo: view.widthAnchor, constant: -32),
        ])
    }

    override func viewDidAppear(_ animated: Bool) {
        super.viewDidAppear(animated)
        if let failure = pendingSetupFailure {
            pendingSetupFailure = nil
            finish(with: .failure(failure), dismissAnimated: true)
            return
        }
        do {
            try scannerController?.startScanning()
        } catch {
            finish(with: .failure(error), dismissAnimated: true)
        }
    }

    override func viewWillDisappear(_ animated: Bool) {
        super.viewWillDisappear(animated)
        scannerController?.stopScanning()
    }

    func cancelAndDismiss() {
        scannerController?.stopScanning()
        finish(with: .success(nil), dismissAnimated: false)
    }

    @objc private func handleCancel() {
        scannerController?.stopScanning()
        finish(with: .success(nil), dismissAnimated: true)
    }

    func presentationControllerDidDismiss(_ presentationController: UIPresentationController) {
        scannerController?.stopScanning()
        let pending = completion
        completion = nil
        pending?(.success(nil))
    }

    // MARK: - DataScannerViewControllerDelegate

    func dataScanner(
        _ dataScanner: DataScannerViewController,
        didAdd addedItems: [RecognizedItem],
        allItems _: [RecognizedItem]
    ) {
        handleRecognized(addedItems)
    }

    func dataScanner(
        _ dataScanner: DataScannerViewController,
        didTapOn item: RecognizedItem
    ) {
        handleRecognized([item])
    }

    private func handleRecognized(_ items: [RecognizedItem]) {
        guard !hasCapturedValidCode else { return }
        for item in items {
            guard case .barcode(let barcode) = item,
                  let payload = barcode.payloadStringValue else { continue }
            do {
                let validated = try TOTPQRCodeDecoder.validateScannedPayload(payload)
                hasCapturedValidCode = true
                scannerController?.stopScanning()
                finish(with: .success(validated.uri), dismissAnimated: true)
                return
            } catch {
                statusLabel.text = String(localized: "Not a valid authenticator QR code.")
            }
        }
    }

    private func finish(with result: Result<String?, Error>, dismissAnimated: Bool) {
        guard let pending = completion else { return }
        completion = nil
        let target = navigationController ?? self
        if target.presentingViewController != nil {
            target.dismiss(animated: dismissAnimated) {
                pending(result)
            }
        } else {
            pending(result)
        }
    }
}
