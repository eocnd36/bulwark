import AVFoundation

final class ReceiptScanner {
    let session = AVCaptureSession()

    func start() throws {
        guard let camera = AVCaptureDevice.default(for: .video) else { return }
        session.addInput(try AVCaptureDeviceInput(device: camera))
        session.startRunning()
    }
}
