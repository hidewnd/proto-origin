import Foundation
import Observation
import UIKit

/// 安全剪贴板服务：开启 localOnly 阻断跨设备通用剪贴板同步，并设置到期自动清除
@Observable
final class ClipboardService {
    private(set) var copiedLabel: String?
    private(set) var remainingSeconds: Int = 0
    private var timerTask: Task<Void, Never>?

    @MainActor
    func copySecret(_ value: String, label: String, clearAfterSeconds: Int) {
        let ttl = max(5, clearAfterSeconds)
        let expireAt = Date().addingTimeInterval(TimeInterval(ttl))

        UIPasteboard.general.setItems(
            [[UIPasteboard.typeAutomatic: value]],
            options: [
                .localOnly: true,
                .expirationDate: expireAt
            ]
        )

        copiedLabel = label
        remainingSeconds = ttl

        timerTask?.cancel()
        timerTask = Task { @MainActor [weak self] in
            while let self, self.remainingSeconds > 0, !Task.isCancelled {
                try? await Task.sleep(for: .seconds(1))
                guard !Task.isCancelled else { return }
                self.remainingSeconds -= 1
                if self.remainingSeconds <= 0 {
                    self.copiedLabel = nil
                }
            }
        }
    }

    @MainActor
    func clearBanner() {
        timerTask?.cancel()
        copiedLabel = nil
        remainingSeconds = 0
    }
}
