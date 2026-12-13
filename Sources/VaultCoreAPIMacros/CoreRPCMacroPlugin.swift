import SwiftCompilerPlugin
import SwiftSyntaxMacros

@main
struct CoreRPCMacroPlugin: CompilerPlugin {
    let providingMacros: [Macro.Type] = [
        CoreRPCMacro.self,
        RPCMethodMacro.self,
    ]
}
