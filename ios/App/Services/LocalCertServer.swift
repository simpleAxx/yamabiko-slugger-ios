import Foundation
import Network
import os

/// Loopback HTTP server handing a generated `.mobileconfig` Root CA profile to Safari
/// for native one-tap iOS installation.
///
/// `@unchecked Sendable` justification: all mutable state (`listener`, `payload`,
/// `stopWork`) is confined to the serial `queue` — `start`/`stop` dispatch onto it,
/// the listener and accepted connections are started on it, so their handlers and
/// receive callbacks also run on it. Nothing touches the state off-queue.
final class LocalCertServer: @unchecked Sendable {
    private let queue = DispatchQueue(label: "yamabiko.cert-server")
    private var listener: NWListener?
    private var payload = Data()
    private var stopWork: DispatchWorkItem?
    private var token = ""
    private var connections: [ObjectIdentifier: NWConnection] = [:]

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
        token = ""
        for conn in connections.values { conn.cancel() }
        connections.removeAll()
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
                self.token = UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased()
                do {
                    let params = NWParameters.tcp
                    params.requiredLocalEndpoint = NWEndpoint.hostPort(host: .ipv4(.loopback), port: .any)
                    let listener = try NWListener(using: params)
                    self.listener = listener
                    let resumed = OSAllocatedUnfairLock(initialState: false)
                    let resumeOnce: (Result<URL, Error>) -> Void = { result in
                        let first = resumed.withLock { flag -> Bool in
                            if flag { return false }
                            flag = true
                            return true
                        }
                        guard first else { return }
                        switch result {
                        case .success(let url): continuation.resume(returning: url)
                        case .failure(let err): continuation.resume(throwing: err)
                        }
                    }
                    listener.newConnectionHandler = { [weak self] conn in
                        self?.handle(connection: conn)
                    }
                    listener.stateUpdateHandler = { [weak self] state in
                        guard let self, self.listener === listener else { return }
                        switch state {
                        case .ready:
                            guard let port = listener.port?.rawValue,
                                  let url = URL(string: "http://127.0.0.1:\(port)/yamabiko-ca.mobileconfig?t=\(self.token)") else {
                                self.stopLocked()
                                resumeOnce(.failure(NSError(domain: "yamabiko.cert-server", code: 3, userInfo: [NSLocalizedDescriptionKey: "无法获取本地服务端口"])))
                                return
                            }
                            let work = DispatchWorkItem { [weak self] in self?.stopLocked() }
                            self.stopWork = work
                            self.queue.asyncAfter(deadline: .now() + 180, execute: work)
                            resumeOnce(.success(url))
                        case .failed(let err):
                            self.stopLocked()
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
        guard connections.count < 4 else {
            connection.cancel()
            return
        }
        let id = ObjectIdentifier(connection)
        connections[id] = connection
        connection.stateUpdateHandler = { [weak self] state in
            switch state {
            case .cancelled, .failed:
                self?.connections.removeValue(forKey: id)
            default:
                break
            }
        }
        queue.asyncAfter(deadline: .now() + 15) { connection.cancel() }
        connection.start(queue: queue)
        connection.receive(minimumIncompleteLength: 1, maximumLength: 8192) { [weak self] data, _, _, _ in
            guard let self else {
                connection.cancel()
                return
            }
            let request = data.flatMap { String(data: $0, encoding: .utf8) } ?? ""
            let requestLine = request.components(separatedBy: "\r\n").first ?? ""
            let parts = requestLine.split(separator: " ")
            let expected = "/yamabiko-ca.mobileconfig?t=\(self.token)"
            guard parts.count >= 2, parts[0] == "GET", String(parts[1]) == expected,
                  !self.token.isEmpty else {
                let deny = Data("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".utf8)
                connection.send(content: deny, completion: .contentProcessed { _ in
                    connection.cancel()
                })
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
