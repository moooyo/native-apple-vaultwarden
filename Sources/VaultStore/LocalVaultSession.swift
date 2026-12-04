import Foundation

package struct LocalVaultSession: Sendable, Equatable {
    package let accountID: String
    package let id: UUID
    package let refreshToken: String?

    package init(accountID: String, id: UUID, refreshToken: String?) {
        self.accountID = accountID
        self.id = id
        self.refreshToken = refreshToken
    }
}
