import SwiftUI

/// A change made by command that only the owner can allow (AG1). One at a time, for this change alone; no button makes it a habit.
struct AgentConfirmationSheet: View {
    let question: AgentConfirmation
    @EnvironmentObject private var changes: AgentChanges

    var body: some View {
        VStack(spacing: 0) {
            Form {
                Section {
                    ForEach(Array(question.facts.enumerated()), id: \.offset) { _, fact in
                        LabeledContent(fact.label) {
                            Text(fact.value).lineLimit(2).truncationMode(.middle).textSelection(.enabled)
                        }
                    }
                    if let caller = question.caller {
                        LabeledContent("请求来自") { Text(caller).foregroundStyle(.secondary) }
                    }
                } header: {
                    Text(AgentChangeAnswers.title(question.command).inAppLanguage).font(.headline).foregroundStyle(.primary)
                }
            }
            .formStyle(.grouped)
            .scrollDisabled(question.facts.count < 8)
            HStack {
                Spacer()
                Button("拒绝", role: .cancel) { changes.respond(to: question.id, allow: false) }
                    .keyboardShortcut(.cancelAction)
                // No default button: Return pressed for something else must not allow it.
                Button(String(localized: "允许|button", defaultValue: "允许")) { changes.respond(to: question.id, allow: true) }
            }
            .padding(.horizontal, 20)
            .padding(.vertical, 12)
        }
        .frame(width: 420)
        .fixedSize(horizontal: false, vertical: true)
        .interactiveDismissDisabled()
        .background(QuittableSheet())
    }
}

/// AppKit does not quit an app under a sheet. This one the owner did not open, so it must not be what keeps Rabbo running: quitting
/// is a no.
private struct QuittableSheet: NSViewRepresentable {
    final class Probe: NSView {
        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            window?.preventsApplicationTerminationWhenModal = false
        }
    }

    func makeNSView(context: Context) -> Probe { Probe() }
    func updateNSView(_ view: Probe, context: Context) {}
}
