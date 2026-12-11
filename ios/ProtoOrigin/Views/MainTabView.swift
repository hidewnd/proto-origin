import SwiftUI

struct MainTabView: View {
    @Bindable var viewModel: VaultViewModel
    @Environment(\.palette) private var palette

    var body: some View {
        VStack(spacing: 0) {
            Group {
                switch viewModel.selectedTab {
                case .items:
                    VaultHomeView(viewModel: viewModel)
                case .categories:
                    CategoriesView(viewModel: viewModel)
                case .sync:
                    DevicesSyncView(viewModel: viewModel)
                case .settings:
                    SettingsView(viewModel: viewModel)
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)

            // 自定义 Endfield 底部导航栏
            HStack(spacing: 0) {
                tabButton(.items, icon: .all, title: .tabItems)
                tabButton(.categories, icon: .folder, title: .tabCategories)
                tabButton(.sync, icon: .sync, title: .tabSync, badgeCount: viewModel.payload.pendingApprovals.count)
                tabButton(.settings, icon: .settings, title: .tabSettings)
            }
            .padding(.top, 9)
            .padding(.bottom, 6)
            .background(palette.rail.ignoresSafeArea(edges: .bottom))
            .overlay(alignment: .top) {
                Rectangle().fill(palette.line).frame(height: 1)
            }
        }
        .background(palette.bg.ignoresSafeArea())
        .sheet(isPresented: $viewModel.showTemplatePicker) {
            TemplatePickerView(viewModel: viewModel)
                .environment(\.palette, palette)
        }
        .sheet(item: $viewModel.editingTemplate) { tpl in
            ItemEditorView(viewModel: viewModel, template: tpl, existingEntry: viewModel.editingExistingEntry)
                .environment(\.palette, palette)
        }
    }

    private func tabButton(_ tab: MainTab, icon: EndfieldIconName, title: L10nKey, badgeCount: Int = 0) -> some View {
        let active = viewModel.selectedTab == tab
        return Button {
            viewModel.selectedTab = tab
        } label: {
            VStack(spacing: 4) {
                ZStack(alignment: .topTrailing) {
                    EndfieldIcon(icon, size: 20, color: active ? palette.marker : palette.muted)
                    if badgeCount > 0 {
                        Circle()
                            .fill(palette.accent)
                            .frame(width: 7, height: 7)
                            .offset(x: 4, y: -2)
                    }
                }
                LocalizedLabel(title, lang: viewModel.language, size: 10, weight: active ? .bold : .medium)
                    .foregroundStyle(active ? palette.ink : palette.muted)
            }
            .frame(maxWidth: .infinity)
            .contentShape(Rectangle())
        }
    }
}
