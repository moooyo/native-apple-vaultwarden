import Foundation

/// Errors thrown while compiling a `LinearRegex` pattern.
public enum LinearRegexError: Error, Sendable, Equatable {
    case emptyPattern
    case patternTooLong
    case invalidSyntax(String)
    case unsupportedFeature(String)
    case stateLimitExceeded
}

/// Pure-Swift Thompson NFA regular expression engine with guaranteed O(N * M) linear-time
/// matching and zero backtracking (structurally immune to catastrophic ReDoS).
///
/// Designed for Bitwarden URI regex matching (`UriMatchType.regex`), defaulting to
/// `caseInsensitive: true` to match Bitwarden clients.
public struct LinearRegex: Sendable, Equatable {
    public static let maxPatternLength = 512
    public static let maxStateCount = 512
    public static let maxGroupDepth = 32

    public let pattern: String
    public let caseInsensitive: Bool

    private let startState: Int
    private let states: [Instruction]

    /// Number of compiled NFA states (always `<= maxStateCount`).
    public var stateCount: Int {
        states.count
    }

    public init(pattern: String, caseInsensitive: Bool = true) throws {
        guard !pattern.isEmpty else {
            throw LinearRegexError.emptyPattern
        }
        guard pattern.count <= Self.maxPatternLength else {
            throw LinearRegexError.patternTooLong
        }

        var parser = Parser(pattern: pattern)
        let ast = try parser.parse()

        var compiler = Compiler(maxStates: Self.maxStateCount)
        let acceptState = try compiler.emit(.accept)
        let start = try compiler.compile(ast, next: acceptState)

        self.pattern = pattern
        self.caseInsensitive = caseInsensitive
        self.startState = start
        self.states = compiler.states
    }

    /// Returns `true` if `pattern` matches anywhere in `input` (substring search,
    /// honoring `^` and `$` anchors when present) in O(input.count * stateCount) time.
    public func matches(_ input: String) -> Bool {
        let scalars = Array(input.unicodeScalars)
        let totalLength = scalars.count
        let numStates = states.count

        var visited = [Int](repeating: 0, count: numStates)
        var generation = 0
        var current: [Int] = []
        var nextSeeds: [Int] = []
        var stack: [Int] = []
        current.reserveCapacity(min(numStates, 64))
        nextSeeds.reserveCapacity(min(numStates, 64))
        stack.reserveCapacity(min(numStates, 64))

        func addEpsilonClosure(from seed: Int, position: Int) -> Bool {
            stack.removeAll(keepingCapacity: true)
            stack.append(seed)
            while let state = stack.popLast() {
                if visited[state] == generation {
                    continue
                }
                visited[state] = generation

                switch states[state] {
                case .accept:
                    return true
                case .match:
                    current.append(state)
                case .jump(let target):
                    stack.append(target)
                case .split(let a, let b):
                    stack.append(b)
                    stack.append(a)
                case .assertStart(let target):
                    if position == 0 {
                        stack.append(target)
                    }
                case .assertEnd(let target):
                    if position == totalLength {
                        stack.append(target)
                    }
                }
            }
            return false
        }

        for position in 0...totalLength {
            generation &+= 1
            if generation == 0 {
                for i in 0..<numStates { visited[i] = 0 }
                generation = 1
            }

            current.removeAll(keepingCapacity: true)

            // Seed the NFA start state at every position for single-pass O(N * M) substring search.
            // Patterns anchored with `^` naturally fail `.assertStart` for `position > 0`.
            if addEpsilonClosure(from: startState, position: position) {
                return true
            }
            for seed in nextSeeds {
                if addEpsilonClosure(from: seed, position: position) {
                    return true
                }
            }

            if position == totalLength {
                break
            }

            let scalar = scalars[position]
            nextSeeds.removeAll(keepingCapacity: true)
            for state in current {
                if case .match(let matcher, let next) = states[state],
                   matcher.matches(scalar, caseInsensitive: caseInsensitive) {
                    nextSeeds.append(next)
                }
            }
        }

        return false
    }

    // MARK: - NFA Instructions & Character Matchers

    private enum Instruction: Sendable, Equatable {
        case match(CharMatcher, next: Int)
        case split(Int, Int)
        case jump(Int)
        case assertStart(next: Int)
        case assertEnd(next: Int)
        case accept
    }

    private enum ClassAtom: Sendable, Equatable {
        case literal(UnicodeScalar)
        case range(UnicodeScalar, UnicodeScalar)
        case digit
        case nonDigit
        case word
        case nonWord
        case whitespace
        case nonWhitespace

        func matches(_ scalar: UnicodeScalar, caseInsensitive: Bool) -> Bool {
            switch self {
            case .literal(let expected):
                return CharMatcher.scalarsEqual(scalar, expected, caseInsensitive: caseInsensitive)
            case .range(let lo, let hi):
                if scalar >= lo && scalar <= hi {
                    return true
                }
                if caseInsensitive {
                    if let toggled = CharMatcher.asciiToggledCase(scalar),
                       toggled >= lo && toggled <= hi {
                        return true
                    }
                    let lowered = CharMatcher.foldScalar(scalar)
                    let loweredLo = CharMatcher.foldScalar(lo)
                    let loweredHi = CharMatcher.foldScalar(hi)
                    if loweredLo <= loweredHi && lowered >= loweredLo && lowered <= loweredHi {
                        return true
                    }
                }
                return false
            case .digit:
                return CharMatcher.isDigit(scalar)
            case .nonDigit:
                return !CharMatcher.isDigit(scalar)
            case .word:
                return CharMatcher.isWord(scalar)
            case .nonWord:
                return !CharMatcher.isWord(scalar)
            case .whitespace:
                return CharMatcher.isWhitespace(scalar)
            case .nonWhitespace:
                return !CharMatcher.isWhitespace(scalar)
            }
        }
    }

    private enum CharMatcher: Sendable, Equatable {
        case anyNonNewline
        case literal(UnicodeScalar)
        case digit
        case nonDigit
        case word
        case nonWord
        case whitespace
        case nonWhitespace
        case charClass(negated: Bool, atoms: [ClassAtom])

        func matches(_ scalar: UnicodeScalar, caseInsensitive: Bool) -> Bool {
            switch self {
            case .anyNonNewline:
                return scalar.value != 0x0A && scalar.value != 0x0D
            case .literal(let expected):
                return Self.scalarsEqual(scalar, expected, caseInsensitive: caseInsensitive)
            case .digit:
                return Self.isDigit(scalar)
            case .nonDigit:
                return !Self.isDigit(scalar)
            case .word:
                return Self.isWord(scalar)
            case .nonWord:
                return !Self.isWord(scalar)
            case .whitespace:
                return Self.isWhitespace(scalar)
            case .nonWhitespace:
                return !Self.isWhitespace(scalar)
            case .charClass(let negated, let atoms):
                var hit = false
                for atom in atoms {
                    if atom.matches(scalar, caseInsensitive: caseInsensitive) {
                        hit = true
                        break
                    }
                }
                return negated ? !hit : hit
            }
        }

        @inline(__always)
        static func isDigit(_ scalar: UnicodeScalar) -> Bool {
            scalar.value >= 0x30 && scalar.value <= 0x39
        }

        @inline(__always)
        static func isWord(_ scalar: UnicodeScalar) -> Bool {
            let v = scalar.value
            return (v >= 0x61 && v <= 0x7A) // a-z
                || (v >= 0x41 && v <= 0x5A) // A-Z
                || (v >= 0x30 && v <= 0x39) // 0-9
                || v == 0x5F                // _
        }

        @inline(__always)
        static func isWhitespace(_ scalar: UnicodeScalar) -> Bool {
            switch scalar.value {
            case 0x20, 0x09, 0x0A, 0x0B, 0x0C, 0x0D:
                return true
            default:
                return false
            }
        }

        @inline(__always)
        static func asciiToggledCase(_ scalar: UnicodeScalar) -> UnicodeScalar? {
            let v = scalar.value
            if v >= 0x41 && v <= 0x5A {
                return UnicodeScalar(v + 32)
            }
            if v >= 0x61 && v <= 0x7A {
                return UnicodeScalar(v - 32)
            }
            return nil
        }

        @inline(__always)
        static func foldScalar(_ scalar: UnicodeScalar) -> UnicodeScalar {
            let v = scalar.value
            if v < 0x80 {
                if v >= 0x41 && v <= 0x5A {
                    return UnicodeScalar(v + 32)!
                }
                return scalar
            }
            let lowered = String(scalar).lowercased()
            if lowered.unicodeScalars.count == 1, let first = lowered.unicodeScalars.first {
                return first
            }
            return scalar
        }

        @inline(__always)
        static func scalarsEqual(
            _ lhs: UnicodeScalar,
            _ rhs: UnicodeScalar,
            caseInsensitive: Bool
        ) -> Bool {
            if lhs == rhs { return true }
            guard caseInsensitive else { return false }
            return foldScalar(lhs) == foldScalar(rhs)
        }
    }

    // MARK: - AST & Recursive-Descent Parser

    private indirect enum Node {
        case empty
        case matcher(CharMatcher)
        case anchorStart
        case anchorEnd
        case concat([Node])
        case alternate([Node])
        case repeatNode(Node, min: Int, max: Int?)
    }

    private struct Parser {
        let scalars: [UnicodeScalar]
        var index: Int = 0
        var groupDepth: Int = 0

        init(pattern: String) {
            self.scalars = Array(pattern.unicodeScalars)
        }

        var isAtEnd: Bool { index >= scalars.count }
        var current: UnicodeScalar { scalars[index] }

        mutating func parse() throws -> Node {
            let node = try parseAlternation()
            guard isAtEnd else {
                throw LinearRegexError.invalidSyntax("unexpected trailing token")
            }
            return node
        }

        private mutating func parseAlternation() throws -> Node {
            var branches: [Node] = [try parseConcat()]
            while !isAtEnd && current == "|" {
                index += 1
                branches.append(try parseConcat())
            }
            if branches.count == 1 {
                return branches[0]
            }
            return .alternate(branches)
        }

        private mutating func parseConcat() throws -> Node {
            var items: [Node] = []
            while !isAtEnd {
                let ch = current
                if ch == ")" || ch == "|" {
                    break
                }
                items.append(try parseQuantified())
            }
            if items.isEmpty {
                return .empty
            }
            if items.count == 1 {
                return items[0]
            }
            return .concat(items)
        }

        private mutating func parseQuantified() throws -> Node {
            let atom = try parseAtom()
            guard !isAtEnd else { return atom }

            let quantifier: (min: Int, max: Int?)?
            switch current {
            case "*":
                index += 1
                quantifier = (0, nil)
            case "+":
                index += 1
                quantifier = (1, nil)
            case "?":
                index += 1
                quantifier = (0, 1)
            case "{":
                quantifier = try parseBraceQuantifierIfValid()
            default:
                quantifier = nil
            }

            guard let quantifier else {
                return atom
            }

            switch atom {
            case .anchorStart, .anchorEnd:
                throw LinearRegexError.invalidSyntax("cannot quantify anchor")
            default:
                break
            }

            // Consume optional non-greedy modifier (`*?`, `+?`, `??`, `{m,n}?`).
            // For boolean substring matching, lazy and greedy quantifiers recognize identical languages.
            if !isAtEnd && current == "?" {
                index += 1
            }

            // Reject ungrouped chained quantifiers such as `a**` or `a+*`.
            if !isAtEnd {
                let next = current
                if next == "*" || next == "+" || next == "?" {
                    throw LinearRegexError.invalidSyntax("chained quantifier without grouping")
                }
            }

            return .repeatNode(atom, min: quantifier.min, max: quantifier.max)
        }

        private mutating func parseAtom() throws -> Node {
            let ch = current
            switch ch {
            case "^":
                index += 1
                return .anchorStart
            case "$":
                index += 1
                return .anchorEnd
            case ".":
                index += 1
                return .matcher(.anyNonNewline)
            case "*":
                throw LinearRegexError.invalidSyntax("unexpected '*'")
            case "+":
                throw LinearRegexError.invalidSyntax("unexpected '+'")
            case "?":
                throw LinearRegexError.invalidSyntax("unexpected '?'")
            case "(":
                return try parseGroup()
            case "[":
                return try parseCharClass()
            case "\\":
                return try parseEscape()
            default:
                index += 1
                return .matcher(.literal(ch))
            }
        }

        private mutating func parseGroup() throws -> Node {
            index += 1 // consume '('
            groupDepth += 1
            guard groupDepth <= LinearRegex.maxGroupDepth else {
                throw LinearRegexError.invalidSyntax("group nesting exceeds limit")
            }
            defer { groupDepth -= 1 }

            if !isAtEnd && current == "?" {
                if index + 1 < scalars.count && scalars[index + 1] == ":" {
                    // Non-capturing group `(?:...)`.
                    index += 2
                } else {
                    // Reject lookahead/lookbehind/inline-flag extensions explicitly.
                    throw LinearRegexError.unsupportedFeature("extended group syntax '(?...'")
                }
            }

            let inner = try parseAlternation()
            guard !isAtEnd && current == ")" else {
                throw LinearRegexError.invalidSyntax("unclosed group '('")
            }
            index += 1 // consume ')'
            return inner
        }

        private mutating func parseEscape() throws -> Node {
            index += 1 // consume '\'
            guard !isAtEnd else {
                throw LinearRegexError.invalidSyntax("trailing backslash")
            }
            let escaped = current
            index += 1

            switch escaped {
            case "d":
                return .matcher(.digit)
            case "D":
                return .matcher(.nonDigit)
            case "w":
                return .matcher(.word)
            case "W":
                return .matcher(.nonWord)
            case "s":
                return .matcher(.whitespace)
            case "S":
                return .matcher(.nonWhitespace)
            case "n":
                return .matcher(.literal("\n"))
            case "r":
                return .matcher(.literal("\r"))
            case "t":
                return .matcher(.literal("\t"))
            case "1", "2", "3", "4", "5", "6", "7", "8", "9", "k":
                throw LinearRegexError.unsupportedFeature("backreference")
            case "b", "B":
                throw LinearRegexError.unsupportedFeature("word boundary")
            default:
                return .matcher(.literal(escaped))
            }
        }

        private mutating func parseCharClass() throws -> Node {
            index += 1 // consume '['
            guard !isAtEnd else {
                throw LinearRegexError.invalidSyntax("unclosed character class")
            }

            var negated = false
            if current == "^" {
                negated = true
                index += 1
            }

            var atoms: [ClassAtom] = []
            var isFirst = true

            while !isAtEnd {
                if current == "]" && !isFirst {
                    index += 1 // consume ']'
                    guard !atoms.isEmpty else {
                        throw LinearRegexError.invalidSyntax("empty character class")
                    }
                    return .matcher(.charClass(negated: negated, atoms: atoms))
                }
                isFirst = false

                let firstAtom = try parseClassSingleAtom()
                // Check for range `a-z` when next is `-` followed by something other than `]`.
                if case .literal(let startScalar) = firstAtom,
                   !isAtEnd && current == "-",
                   index + 1 < scalars.count && scalars[index + 1] != "]" {
                    index += 1 // consume '-'
                    let endAtom = try parseClassSingleAtom()
                    guard case .literal(let endScalar) = endAtom else {
                        throw LinearRegexError.invalidSyntax("invalid character class range")
                    }
                    guard startScalar <= endScalar else {
                        throw LinearRegexError.invalidSyntax("inverted character class range")
                    }
                    atoms.append(.range(startScalar, endScalar))
                } else {
                    atoms.append(firstAtom)
                }
            }

            throw LinearRegexError.invalidSyntax("unclosed character class")
        }

        private mutating func parseClassSingleAtom() throws -> ClassAtom {
            guard !isAtEnd else {
                throw LinearRegexError.invalidSyntax("unclosed character class")
            }
            if current == "\\" {
                index += 1
                guard !isAtEnd else {
                    throw LinearRegexError.invalidSyntax("trailing backslash in character class")
                }
                let escaped = current
                index += 1
                switch escaped {
                case "d": return .digit
                case "D": return .nonDigit
                case "w": return .word
                case "W": return .nonWord
                case "s": return .whitespace
                case "S": return .nonWhitespace
                case "n": return .literal("\n")
                case "r": return .literal("\r")
                case "t": return .literal("\t")
                default: return .literal(escaped)
                }
            }
            let scalar = current
            index += 1
            return .literal(scalar)
        }

        private mutating func parseBraceQuantifierIfValid() throws -> (min: Int, max: Int?)? {
            let savedIndex = index
            index += 1 // tentatively consume '{'

            guard let minVal = readUnsignedInt() else {
                index = savedIndex
                return nil
            }

            if !isAtEnd && current == "}" {
                index += 1
                guard minVal <= LinearRegex.maxStateCount else {
                    throw LinearRegexError.stateLimitExceeded
                }
                return (minVal, minVal)
            }

            guard !isAtEnd && current == "," else {
                index = savedIndex
                return nil
            }
            index += 1 // consume ','

            if !isAtEnd && current == "}" {
                index += 1
                guard minVal <= LinearRegex.maxStateCount else {
                    throw LinearRegexError.stateLimitExceeded
                }
                return (minVal, nil)
            }

            guard let maxVal = readUnsignedInt(), !isAtEnd && current == "}" else {
                index = savedIndex
                return nil
            }
            index += 1 // consume '}'

            guard minVal <= maxVal else {
                throw LinearRegexError.invalidSyntax("quantifier min exceeds max")
            }
            guard maxVal <= LinearRegex.maxStateCount else {
                throw LinearRegexError.stateLimitExceeded
            }
            return (minVal, maxVal)
        }

        private mutating func readUnsignedInt() -> Int? {
            let start = index
            var value = 0
            while !isAtEnd, scalars[index].value >= 0x30 && scalars[index].value <= 0x39 {
                let digit = Int(scalars[index].value - 0x30)
                if value <= LinearRegex.maxStateCount + 1 {
                    value = value * 10 + digit
                }
                index += 1
            }
            return index > start ? value : nil
        }
    }

    // MARK: - Continuation-Passing Thompson NFA Compiler

    private struct Compiler {
        let maxStates: Int
        var states: [Instruction] = []

        mutating func emit(_ instruction: Instruction) throws -> Int {
            guard states.count < maxStates else {
                throw LinearRegexError.stateLimitExceeded
            }
            let id = states.count
            states.append(instruction)
            return id
        }

        mutating func compile(_ node: Node, next: Int) throws -> Int {
            switch node {
            case .empty:
                return next

            case .matcher(let matcher):
                return try emit(.match(matcher, next: next))

            case .anchorStart:
                return try emit(.assertStart(next: next))

            case .anchorEnd:
                return try emit(.assertEnd(next: next))

            case .concat(let items):
                var cont = next
                for item in items.reversed() {
                    cont = try compile(item, next: cont)
                }
                return cont

            case .alternate(let branches):
                var cont = try compile(branches[branches.count - 1], next: next)
                if branches.count >= 2 {
                    for i in stride(from: branches.count - 2, through: 0, by: -1) {
                        let branchStart = try compile(branches[i], next: next)
                        cont = try emit(.split(branchStart, cont))
                    }
                }
                return cont

            case .repeatNode(let inner, let minCount, let maxCount):
                if let maxCount {
                    if maxCount == 0 {
                        return next
                    }
                    var cont = next
                    if maxCount > minCount {
                        for _ in 0..<(maxCount - minCount) {
                            let body = try compile(inner, next: cont)
                            cont = try emit(.split(body, next))
                        }
                    }
                    for _ in 0..<minCount {
                        cont = try compile(inner, next: cont)
                    }
                    return cont
                } else {
                    // Unbounded repetition: `{0,}` (`*`), `{1,}` (`+`), or `{m,}`.
                    let loopSplit = try emit(.split(-1, next))
                    let bodyStart = try compile(inner, next: loopSplit)
                    states[loopSplit] = .split(bodyStart, next)

                    if minCount == 0 {
                        return loopSplit
                    }
                    var cont = bodyStart
                    if minCount > 1 {
                        for _ in 0..<(minCount - 1) {
                            cont = try compile(inner, next: cont)
                        }
                    }
                    return cont
                }
            }
        }
    }
}
