import Foundation

/// `--text`: the same answer for a person. Built from the JSON, so it can never say more than the JSON does.
enum AgentTextOutput {
    static func render(_ response: AgentJSON, command: String) -> String {
        guard response["ok"]?.boolValue == true, let data = response["data"] else {
            let error = response["error"]
            return ([error?["message"]?.stringValue ?? "失败", error?["hint"]?.stringValue].compactMap { $0 }
                + (error?["candidates"]?.arrayValue ?? []).compactMap(\.stringValue).map { "  \($0)" }).joined(separator: "\n")
        }
        switch command {
        case "help": return rows(data["commands"], ["usage", "summary"])
        case "version": return [data["version"], data["build"]].map(text).joined(separator: " ")
        case "status": return status(data)
        case "nodes": return rows(data, ["name", "source", "type"], last: delay)
        case "groups": return rows(data, ["name", "type", "now"])
        case "rules":
            return ([["模式 \(text(data["mode"]))"], data["custom"]?.items.map(text) ?? [],
                     [rows(data["ruleSets"], ["name", "target", "count", "error"])]] as [[String]]).flatMap { $0 }
                .filter { !$0.isEmpty }.joined(separator: "\n")
        case "subs": return rows(data, ["name", "host", "nodes", "updatedAt", "error"])
        case "apps": return rows(data, ["name", "id", "policy", "target"])
        case "connections":
            return rows(data, ["app", "host", "port", "network", "rule"]) { ($0["chain"]?.arrayValue ?? []).map(text).joined(separator: " → ") }
        case "log": return rows(data, ["at", "text", "detail"])
        case "test": return [text(data["name"]), data["node"].map(text), delay(data)].compactMap { $0 }.joined(separator: "\t")
        case "why": return why(data)
        default: return data.encoded
        }
    }

    private static func status(_ data: AgentJSON) -> String {
        var lines = ["Rabbo \(data["on"]?.boolValue == true ? "已打开" : "已停止")", "内核 \(text(data["core"]))"]
        if let error = data["coreError"]?.stringValue { lines.append("原因 \(error)") }
        let exit = [data["exit"]?["group"], data["exit"]?["node"]].compactMap { $0?.stringValue }.joined(separator: " → ")
        lines += ["模式 \(text(data["mode"]))", "网络 \(text(data["network"]))", "出口 \(exit.isEmpty ? text(nil) : exit)"]
        return (lines + (data["problems"]?.items ?? []).map { "问题 \(text($0["text"]))" }).joined(separator: "\n")
    }

    private static func why(_ data: AgentJSON) -> String {
        let route = data["route"]
        let rule = [route?["rule"], route?["payload"]].compactMap { $0?.stringValue }.filter { !$0.isEmpty }.joined(separator: ",")
        var lines = ["\(text(data["host"])):\(text(data["port"])) \(text(data["network"]))", "结论 \(text(data["verdict"]))"]
        if let app = data["app"]?.stringValue { lines.append("应用 \(app)") }
        if !rule.isEmpty { lines.append("规则 \(rule)") }
        if let chain = route?["chain"]?.arrayValue, !chain.isEmpty { lines.append("出口 \(chain.map(text).joined(separator: " → "))") }
        return (lines + (data["steps"]?.arrayValue ?? []).map { step in
            [text(step["step"]), text(step["outcome"]), step["ms"]?.intValue.map { "\($0) ms" }, step["detail"]?.stringValue].compactMap { $0 }.joined(separator: " ")
        }).joined(separator: "\n")
    }

    private static func delay(_ item: AgentJSON) -> String { item["delayMs"]?.intValue.map { "\($0) ms" } ?? text(item["delay"]) }

    private static func rows(_ list: AgentJSON?, _ fields: [String], last: ((AgentJSON) -> String)? = nil) -> String {
        let items = list?.items ?? []
        var lines = items.map { item in (fields.map { text(item[$0]) } + [last?(item)].compactMap { $0 }).joined(separator: "\t") }
        if let total = list?["total"]?.intValue, total > items.count { lines.append("共 \(total)") }
        return lines.joined(separator: "\n")
    }

    private static func text(_ value: AgentJSON?) -> String {
        switch value {
        case nil, .null?: "—"
        case let .string(text)?: text
        case let value?: value.encoded
        }
    }
}
