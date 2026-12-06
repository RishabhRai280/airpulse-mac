import Combine
import SwiftUI

// MARK: - Responsive Window Layout Helpers

private struct ContainerWidthPreferenceKey: PreferenceKey {
    static var defaultValue: CGFloat = 0
    static func reduce(value: inout CGFloat, nextValue: () -> CGFloat) {
        let next = nextValue()
        if next > 0 { value = next }
    }
}

private final class WidthTrackerState: ObservableObject {
    @Published var width: CGFloat = 920
}

struct ResponsiveScrollView<Content: View>: View {
    @StateObject private var tracker = WidthTrackerState()
    private let content: (CGFloat) -> Content

    init(@ViewBuilder content: @escaping (CGFloat) -> Content) {
        self.content = content
    }

    var body: some View {
        ScrollView {
            content(tracker.width)
                .frame(maxWidth: .infinity, alignment: .leading)
        }
        .background(
            GeometryReader { geo in
                Color.clear
                    .preference(key: ContainerWidthPreferenceKey.self, value: geo.size.width)
            }
        )
        .onPreferenceChange(ContainerWidthPreferenceKey.self) { newWidth in
            guard newWidth > 0, abs(newWidth - tracker.width) > 2 else { return }
            DispatchQueue.main.async {
                tracker.width = newWidth
            }
        }
    }
}

struct AdaptiveHeader<Leading: View, Trailing: View>: View {
    let isCompact: Bool
    var spacing: CGFloat = 12
    private let leading: Leading
    private let trailing: Trailing

    init(
        isCompact: Bool,
        spacing: CGFloat = 12,
        @ViewBuilder leading: () -> Leading,
        @ViewBuilder trailing: () -> Trailing
    ) {
        self.isCompact = isCompact
        self.spacing = spacing
        self.leading = leading()
        self.trailing = trailing()
    }

    var body: some View {
        if isCompact {
            VStack(alignment: .leading, spacing: spacing) {
                leading
                trailing
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        } else {
            HStack(alignment: .center, spacing: spacing) {
                leading
                Spacer(minLength: 12)
                trailing
            }
        }
    }
}

// MARK: - Bento Card Container

struct ModernCard<Header: View, Content: View>: View {
    private let header: Header
    private let content: Content

    init(
        @ViewBuilder header: () -> Header,
        @ViewBuilder content: () -> Content
    ) {
        self.header = header()
        self.content = content()
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            header
            Divider()
                .opacity(0.4)
            content
            Spacer(minLength: 0)
        }
        .padding(18)
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        .background(
            RoundedRectangle(cornerRadius: 14, style: .continuous)
                .fill(Color(nsColor: .controlBackgroundColor).opacity(0.68))
        )
        .overlay(
            RoundedRectangle(cornerRadius: 14, style: .continuous)
                .strokeBorder(
                    LinearGradient(
                        colors: [.white.opacity(0.13), .white.opacity(0.03)],
                        startPoint: .topLeading,
                        endPoint: .bottomTrailing
                    ),
                    lineWidth: 1
                )
        )
        .shadow(color: .black.opacity(0.14), radius: 8, x: 0, y: 3)
    }
}

// MARK: - Circular Ring Gauge

struct RingGaugeView: View {
    let progress: Double
    let valueText: String
    let unitText: String
    let caption: String
    let color: Color
    var size: CGFloat = 72

    private var clamped: Double {
        min(1.0, max(0.05, progress))
    }

    var body: some View {
        VStack(spacing: 6) {
            ZStack {
                Circle()
                    .stroke(color.opacity(0.16), lineWidth: 6.5)

                Circle()
                    .trim(from: 0, to: clamped)
                    .stroke(
                        AngularGradient(
                            colors: [color.opacity(0.65), color],
                            center: .center
                        ),
                        style: StrokeStyle(lineWidth: 6.5, lineCap: .round)
                    )
                    .rotationEffect(.degrees(-90))
                    .animation(.spring(response: 0.65, dampingFraction: 0.82), value: clamped)

                VStack(spacing: 0) {
                    Text(valueText)
                        .font(.system(size: size * 0.24, weight: .bold, design: .rounded))
                        .monospacedDigit()
                        .contentTransition(.numericText())
                    if !unitText.isEmpty {
                        Text(unitText)
                            .font(.system(size: 9, weight: .medium))
                            .foregroundStyle(.secondary)
                    }
                }
            }
            .frame(width: size, height: size)

            Text(caption)
                .font(.caption2.weight(.medium))
                .foregroundStyle(.secondary)
        }
    }
}

// MARK: - Pro Monochrome Device Icon

struct DeviceAvatarView: View {
    let category: DeviceCategory
    let isActive: Bool

    var body: some View {
        RoundedRectangle(cornerRadius: 10, style: .continuous)
            .fill(Color.primary.opacity(isActive ? 0.07 : 0.03))
            .frame(width: 36, height: 36)
            .overlay(
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .strokeBorder(Color.primary.opacity(isActive ? 0.12 : 0.06), lineWidth: 1)
            )
            .overlay(
                Image(systemName: category.symbolName)
                    .font(.system(size: 15, weight: .medium))
                    .foregroundStyle(isActive ? Color.primary.opacity(0.88) : Color.secondary.opacity(0.65))
            )
    }
}

// MARK: - Smooth Hover Highlight Container

private final class HoverLocalState: ObservableObject {
    @Published var isHovered: Bool = false
}

struct HoverHighlightRow<Content: View>: View {
    @StateObject private var local = HoverLocalState()
    let content: Content

    init(@ViewBuilder content: () -> Content) {
        self.content = content()
    }

    var body: some View {
        content
            .padding(.horizontal, 10)
            .padding(.vertical, 8)
            .background(
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .fill(local.isHovered ? Color.primary.opacity(0.055) : Color.clear)
            )
            .animation(.easeInOut(duration: 0.16), value: local.isHovered)
            .onHover { hovering in
                DispatchQueue.main.async {
                    local.isHovered = hovering
                }
            }
    }
}

// MARK: - Segmented Pill Switcher with Smooth Sliding Highlight

struct AnimatedSegmentedBar<Option: Hashable & Identifiable>: View {
    let options: [Option]
    let title: (Option) -> String
    let selection: Binding<Option>
    @Namespace private var pillNamespace

    var body: some View {
        ViewThatFits(in: .horizontal) {
            pillsRow
            ScrollView(.horizontal, showsIndicators: false) {
                pillsRow
            }
            .fixedSize(horizontal: false, vertical: true)
        }
        .padding(3)
        .background(
            RoundedRectangle(cornerRadius: 9, style: .continuous)
                .fill(Color.secondary.opacity(0.12))
        )
    }

    private var pillsRow: some View {
        HStack(spacing: 4) {
            ForEach(options) { option in
                let isSelected = option == selection.wrappedValue
                Button {
                    withAnimation(.spring(response: 0.32, dampingFraction: 0.78)) {
                        selection.wrappedValue = option
                    }
                } label: {
                    Text(title(option))
                        .font(.callout.weight(isSelected ? .semibold : .regular))
                        .foregroundStyle(isSelected ? Color.primary : Color.secondary)
                        .lineLimit(1)
                        .fixedSize(horizontal: true, vertical: false)
                        .padding(.horizontal, 12)
                        .padding(.vertical, 6)
                        .background {
                            if isSelected {
                                RoundedRectangle(cornerRadius: 7, style: .continuous)
                                    .fill(Color.accentColor.opacity(0.22))
                                    .overlay(
                                        RoundedRectangle(cornerRadius: 7, style: .continuous)
                                            .strokeBorder(Color.accentColor.opacity(0.45), lineWidth: 1)
                                    )
                                    .matchedGeometryEffect(id: "segmentPill", in: pillNamespace)
                            }
                        }
                }
                .buttonStyle(.plain)
            }
        }
    }
}
