import VaultPrimitives

/// Reduce only the contiguous, unreferenced tail. An edit inherits the
/// earliest slot's ancestor, but takes its entire body and parent together.
enum OutboxSuffix {
    struct Slot {
        let original: OutboxRow
        var body: OutboxRow
        var operation: OutboxOpType
    }

    static func reduce(_ commands: [OutboxRow]) throws -> [Slot] {
        var stack = [Slot]()
        for row in commands {
            guard let previous = stack.last else {
                stack.append(Slot(original: row, body: row, operation: row.opType))
                continue
            }
            guard row.opType != .create, previous.operation != .delete else {
                throw VaultStorageError.constraintViolation("Invalid command after a terminal decision")
            }
            if row.opType == .delete {
                let first = stack[0]
                stack = first.operation == .create ? [] : [Slot(original: first.original, body: row, operation: .delete)]
                continue
            }
            switch (previous.operation, row.opType) {
            case (.trash, .restore), (.restore, .trash), (.archive, .unarchive), (.unarchive, .archive):
                stack.removeLast()
            case (.create, .update), (.update, .update), (.trash, .trash), (.restore, .restore),
                 (.archive, .archive), (.unarchive, .unarchive), (.removePassword, .removePassword),
                 (.updateCollections, .updateCollections):
                stack[stack.count - 1].body = row
            default:
                stack.append(Slot(original: row, body: row, operation: row.opType))
            }
        }
        return stack
    }
}
