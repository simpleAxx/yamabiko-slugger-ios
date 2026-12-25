import Foundation
import Network

/// Loopback HTTP server handing a generated `.mobileconfig` Root CA profile to Safari
/// for native one-tap iOS installation.
final class LocalCertServer {
    private let queue = DispatchQueue(label: "yamabiko.cert-server")
    private var listener: NWListener?
    private var payload = Data()
    private var stopWork: DispatchWorkItem?

    func stop() {
        queue.async { [weak self] in
            self?.stopLocked()
        }
    }

    private func stopLocked() {
        stopWork?.cancel()
        stopWork = nil
        listener?.cancel()
        listener = nil
        payload = Data()
    }

    func start(mobileConfigXML: String) async throws -> URL {
        let data = Data(mobileConfigXML.utf8)
        guard !data.isEmpty else {
            throw NSError(domain: "yamabiko.cert-server", code: 1, userInfo: [NSLocalizedDescriptionKey: "描述文件内容为空"])
        }
        return try await withCheckedThrowingContinuation { continuation in
            queue.async { [weak self] in
                guard let self else {
                    continuation.resume(throwing: NSError(domain: "yamabiko.cert-server", code: 2, userInfo: [NSLocalizedDescriptionKey: "本地证书服务已释放"]))
                    return
                }
                self.stopLocked()
                self.payload = data
                do {
                    let params = NWParameters.tcp
                    params.requiredLocalEndpoint = NWEndpoint.hostPort(host: .ipv4(.loopback), port: .any)
                    let listener = try NWListener(using: params)
                    self.listener = listener
                    var resumed = false
                    let resumeOnce: (Result<URL, Error>) -> Void = { result in
                        guard !resumed else { return }
                        resumed = true
                        switch result {
                        case .success(let url): continuation.resume(returning: url)
                        case .failure(let err): continuation.resume(throwing: err)
                        }
                    }
                    listener.newConnectionHandler = { [weak self] conn in
                        self?.handle(connection: conn)
                    }
                    listener.stateUpdateHandler = { [weak self] state in
                        switch state {
                        case .ready:
                            guard let port = listener.port?.rawValue,
                                  let url = URL(string: "http://127.0.0.1:\(port)/yamabiko-ca.mobileconfig") else {
                                self?.stopLocked()
                                resumeOnce(.failure(NSError(domain: "yamabiko.cert-server", code: 3, userInfo: [NSLocalizedDescriptionKey: "无法获取本地服务端口"])))
                                return
                            }
                            let work = DispatchWorkItem { [weak self] in self?.stopLocked() }
                            self?.stopWork = work
                            self?.queue.asyncAfter(deadline: .now() + 180, execute: work)
                            resumeOnce(.success(url))
                        case .failed(let err):
                            self?.stopLocked()
                            resumeOnce(.failure(err))
                        default:
                            break
                        }
                    }
                    listener.start(queue: self.queue)
                } catch {
                    self.stopLocked()
                    continuation.resume(throwing: error)
                }
            }
        }
    }

    private func handle(connection: NWConnection) {
        connection.start(queue: queue)
        connection.receive(minimumIncompleteLength: 1, maximumLength: 8192) { [weak self] _, _, _, _ in
            guard let self else {
                connection.cancel()
                return
            }
            let body = self.payload
            let header =
                "HTTP/1.1 200 OK\r\n" +
                "Content-Type: application/x-apple-aspen-config\r\n" +
                "Content-Disposition: attachment; filename=\"Yamabiko-MitM-CA.mobileconfig\"\r\n" +
                "Content-Length: \(body.count)\r\n" +
                "Cache-Control: no-store\r\n" +
                "Connection: close\r\n\r\n"
            var response = Data(header.utf8)
            response.append(body)
            connection.send(content: response, completion: .contentProcessed { _ in
                connection.cancel()
            })
        }
    }
}
