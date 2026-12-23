import 'dart:async';
import 'dart:io';
import 'package:flutter/material.dart';
import 'package:qr_flutter/qr_flutter.dart';
import '../models/vault_models.dart';
import '../services/build_features.dart';
import '../state/vault_controller.dart';
import '../theme/veyl_theme.dart';
import '../widgets/accept_share_sheet.dart';
import '../widgets/add_item_sheet.dart';
import '../widgets/share_item_sheet.dart';
import '../widgets/file_storage_widgets.dart';
import '../widgets/project_action_sheets.dart';

class VaultView extends StatefulWidget {
  const VaultView({super.key, required this.controller});

  final VaultController controller;

  @override
  State<VaultView> createState() => _VaultViewState();
}

class _VaultViewState extends State<VaultView> {
  final _searchCtrl = TextEditingController();
  int _viewMode = 0; // 0: 全部凭证, 1: 按项目
  String? _kindFilter;
  String? _envFilter;
  String? _projectFilter;
  String? _selectedProjectKey;
  bool _showingProjectSecretDetail = false;

  @override
  void dispose() {
    _searchCtrl.dispose();
    super.dispose();
  }

  bool _itemMatchesQuery(ItemSummary item, String q) {
    if (q.isEmpty) return true;
    final lower = q.toLowerCase();
    if (item.title.toLowerCase().contains(lower)) return true;
    if (item.kindLabel.toLowerCase().contains(lower)) return true;
    if ((item.effectiveProject ?? '').toLowerCase().contains(lower)) return true;
    if ((item.env ?? '').toLowerCase().contains(lower)) return true;
    if ((item.username ?? '').toLowerCase().contains(lower)) return true;
    if (item.gitRepos.any((r) => r.toLowerCase().contains(lower))) return true;
    if (item.allowedHosts.any((h) => h.toLowerCase().contains(lower))) {
      return true;
    }
    if ((item.fileName ?? '').toLowerCase().contains(lower)) return true;
    if (item.tags.any((t) => t.toLowerCase().contains(lower))) return true;
    return false;
  }

  List<ItemSummary> _filterItems(
    List<ItemSummary> all, {
    bool applyKind = true,
    bool applyEnv = true,
  }) {
    final q = _searchCtrl.text.trim();
    return all.where((item) {
      if (applyKind && _kindFilter != null && item.kind != _kindFilter) {
        return false;
      }
      if (applyEnv &&
          _envFilter != null &&
          (item.env?.toLowerCase() ?? '') != _envFilter) {
        return false;
      }
      if (_projectFilter != null) {
        final eff = item.effectiveProject;
        if (_projectFilter == '__unassigned__') {
          if (eff != null) return false;
        } else if ((eff?.toLowerCase() ?? '') != _projectFilter) {
          return false;
        }
      }
      if (q.isNotEmpty && !_itemMatchesQuery(item, q)) return false;
      return true;
    }).toList();
  }

  List<ItemSummary> _filteredItems(List<ItemSummary> all) => _filterItems(all);

  List<ProjectGroup> _filteredProjectGroups(List<ProjectGroup> groups) {
    final q = _searchCtrl.text.trim().toLowerCase();
    if (q.isEmpty) return groups;
    return groups.where((g) {
      if (g.displayName.toLowerCase().contains(q)) return true;
      if (g.gitRepos.any((r) => r.toLowerCase().contains(q))) return true;
      return g.items.any((it) => _itemMatchesQuery(it, q));
    }).toList();
  }

  void _openProjectView(String projectName) {
    setState(() {
      _viewMode = 1;
      _selectedProjectKey = projectName.trim().toLowerCase();
      _showingProjectSecretDetail = false;
      _searchCtrl.clear();
    });
  }

  void _clearAllFilters() {
    setState(() {
      _searchCtrl.clear();
      _kindFilter = null;
      _envFilter = null;
      _projectFilter = null;
    });
  }
  @override
  Widget build(BuildContext context) {
    final ctrl = widget.controller;
    final groups = ctrl.projectGroups;
    final namedProjectCount = groups.where((g) => !g.isUnassigned).length;
    final kindBase = _filterItems(ctrl.items, applyKind: false, applyEnv: true);
    final kindCounts = <String, int>{};
    for (final it in kindBase) {
      kindCounts[it.kind] = (kindCounts[it.kind] ?? 0) + 1;
    }
    final envBase = _filterItems(ctrl.items, applyKind: true, applyEnv: false);
    final envCounts = <String, int>{};
    for (final it in envBase) {
      final e = it.env?.toLowerCase();
      if (e != null && e.isNotEmpty) {
        envCounts[e] = (envCounts[e] ?? 0) + 1;
      }
    }

    return Column(
      children: [
        Padding(
          padding: const EdgeInsets.fromLTRB(16, 12, 16, 0),
          child: SizedBox(
            width: double.infinity,
            child: SegmentedButton<int>(
              segments: [
                ButtonSegment<int>(
                  value: 0,
                  icon: const Icon(Icons.list_alt_outlined, size: 16),
                  label: Text(
                    ctrl.items.isNotEmpty
                        ? '全部凭证 (${ctrl.items.length})'
                        : '全部凭证',
                    key: const Key('vault_mode_all'),
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                  ),
                ),
                ButtonSegment<int>(
                  value: 1,
                  icon: const Icon(Icons.workspaces_outlined, size: 16),
                  label: Text(
                    namedProjectCount > 0
                        ? '按项目 ($namedProjectCount)'
                        : '按项目',
                    key: const Key('vault_mode_projects'),
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                  ),
                ),
              ],
              selected: {_viewMode},
              onSelectionChanged: (s) {
                setState(() {
                  _viewMode = s.first;
                  _showingProjectSecretDetail = false;
                  if (_viewMode == 1 &&
                      _selectedProjectKey == null &&
                      groups.isNotEmpty) {
                    _selectedProjectKey = groups.first.key;
                  }
                });
              },
            ),
          ),
        ),
        if (_viewMode == 0)
          _AllFilterBar(
            searchCtrl: _searchCtrl,
            kindFilter: _kindFilter,
            envFilter: _envFilter,
            projectFilter: _projectFilter,
            projectGroups: groups,
            totalCount: kindBase.length,
            kindCounts: kindCounts,
            envCounts: envCounts,
            onQueryChanged: (_) => setState(() {}),
            onKindChanged: (k) => setState(() => _kindFilter = k),
            onEnvChanged: (e) => setState(() => _envFilter = e),
            onProjectChanged: (p) => setState(() => _projectFilter = p),
            onAcceptSharePressed: () => showAcceptShareSheet(context, ctrl),
            onAddPressed: () => showAddOrEditItemSheet(context, ctrl),
          )
        else
          _ProjectSearchBar(
            searchCtrl: _searchCtrl,
            onQueryChanged: (_) => setState(() {}),
            onAddPressed: () {
              final active = groups.cast<ProjectGroup?>().firstWhere(
                    (g) => g?.key == _selectedProjectKey,
                    orElse: () => null,
                  );
              showAddOrEditItemSheet(
                context,
                ctrl,
                initialProject: active?.projectName,
                initialRepoId: active?.primaryRepo,
              );
            },
          ),
        if (_viewMode == 0 &&
            kEnableLocalSshImport &&
            _kindFilter == 'ssh_key' &&
            (Platform.isMacOS || Platform.isLinux || Platform.isWindows))
          Padding(
            padding: const EdgeInsets.fromLTRB(16, 0, 16, 8),
            child: Container(
              width: double.infinity,
              padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
              decoration: BoxDecoration(
                color: VeylTheme.surfaceOf(context),
                borderRadius: BorderRadius.circular(10),
                border: Border.all(color: VeylTheme.borderOf(context)),
              ),
              child: Wrap(
                spacing: 10,
                runSpacing: 8,
                alignment: WrapAlignment.spaceBetween,
                crossAxisAlignment: WrapCrossAlignment.center,
                children: [
                  Row(
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      const Icon(
                        Icons.terminal_outlined,
                        size: 18,
                        color: VeylColors.cobalt,
                      ),
                      const SizedBox(width: 8),
                      Text(
                        '已同步 ${ctrl.items.where((it) => it.kind == 'ssh_key' || it.isSshHost).length} 项 SSH 密钥/账户',
                        style: const TextStyle(
                          fontSize: 12.5,
                          fontWeight: FontWeight.w600,
                        ),
                      ),
                    ],
                  ),
                  FilledButton.tonalIcon(
                    key: const Key('vault_import_local_ssh_btn'),
                    onPressed: ctrl.busy || ctrl.syncing
                        ? null
                        : () => ctrl.importLocalSsh(syncAfter: true),
                    icon: const Icon(Icons.upload_outlined, size: 16),
                    label: const Text('同步本机 ~/.ssh'),
                  ),
                ],
              ),
            ),
          ),
        if (_viewMode == 0 && _kindFilter == 'secure_file')
          Padding(
            padding: const EdgeInsets.fromLTRB(16, 0, 16, 8),
            child: StorageQuotaBar(usage: ctrl.storageUsage, compact: true),
          ),
        Expanded(
          child: _viewMode == 0
              ? _buildAllVaultBody(ctrl)
              : _buildProjectVaultBody(ctrl, groups),
        ),
      ],
    );
  }

  Widget _buildAllVaultBody(VaultController ctrl) {
    if (ctrl.items.isEmpty) {
      return _EmptyVaultState(ctrl: ctrl);
    }
    final filtered = _filteredItems(ctrl.items);
    if (filtered.isEmpty) {
      return _NoMatchFilterState(
        message: '当前筛选条件下无匹配凭证',
        onClear: _clearAllFilters,
      );
    }

    return LayoutBuilder(
      builder: (context, constraints) {
        final isWide = constraints.maxWidth >= 780;
        if (isWide) {
          return Row(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              SizedBox(
                width: 340,
                child: _ItemListPane(
                  items: filtered,
                  selectedItemId: ctrl.selectedItemId,
                  onTapItem: (item) => ctrl.selectItem(item.itemId),
                ),
              ),
              VerticalDivider(width: 1, color: VeylTheme.borderOf(context)),
              Expanded(
                child: _DetailContainer(
                  ctrl: ctrl,
                  onOpenProject: _openProjectView,
                ),
              ),
            ],
          );
        }
        return _ItemListPane(
          items: filtered,
          selectedItemId: ctrl.selectedItemId,
          onTapItem: (item) async {
            await ctrl.selectItem(item.itemId);
            if (!context.mounted) return;
            Navigator.of(context).push(
              MaterialPageRoute<void>(
                builder: (routeCtx) => Scaffold(
                  appBar: AppBar(title: Text(item.title)),
                  body: SafeArea(
                    child: AnimatedBuilder(
                      animation: ctrl,
                      builder: (_, _) => _DetailContainer(
                        ctrl: ctrl,
                        onOpenProject: (proj) {
                          Navigator.of(routeCtx).pop();
                          _openProjectView(proj);
                        },
                      ),
                    ),
                  ),
                ),
              ),
            );
          },
        );
      },
    );
  }

  Widget _buildProjectVaultBody(
    VaultController ctrl,
    List<ProjectGroup> allGroups,
  ) {
    if (ctrl.items.isEmpty) {
      return _EmptyVaultState(ctrl: ctrl);
    }
    final filteredGroups = _filteredProjectGroups(allGroups);
    if (filteredGroups.isEmpty) {
      return _NoMatchFilterState(
        message: '未找到匹配的项目或密钥',
        onClear: () => setState(() => _searchCtrl.clear()),
      );
    }

    final activeGroup = filteredGroups.firstWhere(
      (g) => g.key == _selectedProjectKey,
      orElse: () => filteredGroups.first,
    );

    return LayoutBuilder(
      builder: (context, constraints) {
        final isWide = constraints.maxWidth >= 780;
        if (isWide) {
          return Row(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              SizedBox(
                width: 280,
                child: _ProjectListPane(
                  groups: filteredGroups,
                  selectedKey: activeGroup.key,
                  onSelectGroup: (g) {
                    setState(() {
                      _selectedProjectKey = g.key;
                      _showingProjectSecretDetail = false;
                    });
                  },
                ),
              ),
              VerticalDivider(width: 1, color: VeylTheme.borderOf(context)),
              Expanded(
                child: _showingProjectSecretDetail && ctrl.selectedItemId != null
                    ? Column(
                        crossAxisAlignment: CrossAxisAlignment.stretch,
                        children: [
                          Container(
                            padding: const EdgeInsets.symmetric(
                              horizontal: 12,
                              vertical: 8,
                            ),
                            decoration: BoxDecoration(
                              color: VeylTheme.surfaceOf(context),
                              border: Border(
                                bottom: BorderSide(
                                  color: VeylTheme.borderOf(context),
                                ),
                              ),
                            ),
                            child: Row(
                              children: [
                                TextButton.icon(
                                  key: const Key('project_back_to_list_btn'),
                                  onPressed: () => setState(
                                    () => _showingProjectSecretDetail = false,
                                  ),
                                  icon: const Icon(Icons.arrow_back, size: 16),
                                  label: Text('返回 ${activeGroup.displayName}'),
                                ),
                              ],
                            ),
                          ),
                          Expanded(
                            child: _DetailContainer(
                              ctrl: ctrl,
                              onOpenProject: _openProjectView,
                            ),
                          ),
                        ],
                      )
                    : _ProjectDetailPane(
                        ctrl: ctrl,
                        group: activeGroup,
                        onTapSecret: (item) async {
                          await ctrl.selectItem(item.itemId);
                          if (!mounted) return;
                          setState(() => _showingProjectSecretDetail = true);
                        },
                      ),
              ),
            ],
          );
        }

        return _ProjectListPane(
          groups: filteredGroups,
          selectedKey: null,
          onSelectGroup: (g) {
            setState(() => _selectedProjectKey = g.key);
            Navigator.of(context).push(
              MaterialPageRoute<void>(
                builder: (projRouteCtx) => AnimatedBuilder(
                  animation: ctrl,
                  builder: (ctx, _) {
                    final liveGroup = ctrl.projectGroups.firstWhere(
                      (itemGroup) => itemGroup.key == g.key,
                      orElse: () => ProjectGroup(
                        projectName: g.projectName,
                        items: const [],
                      ),
                    );
                    return Scaffold(
                      appBar: AppBar(title: Text(liveGroup.displayName)),
                      body: SafeArea(
                        child: _ProjectDetailPane(
                          ctrl: ctrl,
                          group: liveGroup,
                          onTapSecret: (item) async {
                            await ctrl.selectItem(item.itemId);
                            if (!ctx.mounted) return;
                            Navigator.of(ctx).push(
                              MaterialPageRoute<void>(
                                builder: (detailCtx) => Scaffold(
                                  appBar: AppBar(title: Text(item.title)),
                                  body: SafeArea(
                                    child: AnimatedBuilder(
                                      animation: ctrl,
                                      builder: (_, _) => _DetailContainer(
                                        ctrl: ctrl,
                                        onOpenProject: (_) {
                                          Navigator.of(detailCtx).pop();
                                        },
                                      ),
                                    ),
                                  ),
                                ),
                              ),
                            );
                          },
                        ),
                      ),
                    );
                  },
                ),
              ),
            );
          },
        );
      },
    );
  }
}

class _ChipCountLabel extends StatelessWidget {
  const _ChipCountLabel({
    required this.label,
    required this.count,
    required this.selected,
  });

  final String label;
  final int count;
  final bool selected;

  @override
  Widget build(BuildContext context) {
    final muted = VeylTheme.mutedOf(context);
    return Row(
      mainAxisSize: MainAxisSize.min,
      children: [
        Text(label),
        const SizedBox(width: 5),
        Text(
          '$count',
          style: TextStyle(
            fontSize: 11.5,
            fontWeight: FontWeight.w600,
            fontFeatures: const [FontFeature.tabularFigures()],
            color: selected
                ? null
                : (count == 0 ? muted.withValues(alpha: 0.55) : muted),
          ),
        ),
      ],
    );
  }
}

class _AllFilterBar extends StatelessWidget {
  const _AllFilterBar({
    required this.searchCtrl,
    required this.kindFilter,
    required this.envFilter,
    required this.projectFilter,
    required this.projectGroups,
    required this.totalCount,
    required this.kindCounts,
    required this.envCounts,
    required this.onQueryChanged,
    required this.onKindChanged,
    required this.onAcceptSharePressed,
    required this.onEnvChanged,
    required this.onProjectChanged,
    required this.onAddPressed,
  });

  final TextEditingController searchCtrl;
  final String? kindFilter;
  final String? envFilter;
  final String? projectFilter;
  final List<ProjectGroup> projectGroups;
  final int totalCount;
  final Map<String, int> kindCounts;
  final Map<String, int> envCounts;
  final ValueChanged<String> onQueryChanged;
  final ValueChanged<String?> onKindChanged;
  final VoidCallback onAcceptSharePressed;
  final ValueChanged<String?> onEnvChanged;
  final ValueChanged<String?> onProjectChanged;
  final VoidCallback onAddPressed;

  String _projectLabel() {
    if (projectFilter == null) return '全部项目';
    if (projectFilter == '__unassigned__') return '未归类';
    for (final g in projectGroups) {
      if (g.key == projectFilter) return g.displayName;
    }
    return projectFilter!;
  }

  @override
  Widget build(BuildContext context) {
    const kindFilters = [
      (null, '全部'),
      ('login', '网页登录'),
      ('api_secret', 'API 密钥'),
      ('env_bundle', '.env'),
      ('ssh_key', 'SSH'),
      ('secure_note', '笔记'),
      ('secure_file', '安全文件'),
    ];
    const envFilters = ['dev', 'staging', 'prod'];
    final border = VeylTheme.borderOf(context);
    final accent = VeylTheme.accentOf(context);
    final accentSoft = VeylTheme.accentSoftOf(context);

    return Padding(
      padding: const EdgeInsets.fromLTRB(16, 10, 16, 8),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Row(
            children: [
              Expanded(
                child: TextField(
                  key: const Key('vault_search_field'),
                  controller: searchCtrl,
                  onChanged: onQueryChanged,
                  decoration: InputDecoration(
                    hintText: '搜索名称、项目、仓库、域名或标签...',
                    prefixIcon: const Icon(Icons.search, size: 20),
                    suffixIcon: searchCtrl.text.isEmpty
                        ? null
                        : IconButton(
                            icon: const Icon(Icons.clear, size: 18),
                            onPressed: () {
                              searchCtrl.clear();
                              onQueryChanged('');
                            },
                          ),
                  ),
                ),
              ),
              const SizedBox(width: 8),
              OutlinedButton.icon(
                key: const Key('vault_accept_share_btn'),
                onPressed: onAcceptSharePressed,
                icon: const Icon(Icons.download_for_offline_outlined, size: 18),
                label: const Text('接收分享'),
              ),
              const SizedBox(width: 8),
              FilledButton.icon(
                key: const Key('vault_add_btn'),
                onPressed: onAddPressed,
                icon: const Icon(Icons.add, size: 18),
                label: const Text('新增'),
              ),
            ],
          ),
          const SizedBox(height: 10),
          SingleChildScrollView(
            scrollDirection: Axis.horizontal,
            child: Row(
              children: [
                ...kindFilters.map((f) {
                  final selected = kindFilter == f.$1;
                  final count = f.$1 == null ? totalCount : (kindCounts[f.$1] ?? 0);
                  return Padding(
                    padding: const EdgeInsets.only(right: 6),
                    child: ChoiceChip(
                      key: Key('kind_filter_${f.$1 ?? 'all'}'),
                      label: _ChipCountLabel(
                        label: f.$2,
                        count: count,
                        selected: selected,
                      ),
                      selected: selected,
                      onSelected: (_) => onKindChanged(f.$1),
                    ),
                  );
                }),
                Container(
                  width: 1,
                  height: 22,
                  margin: const EdgeInsets.symmetric(horizontal: 6),
                  color: border,
                ),
                ...envFilters.map((env) {
                  final selected = envFilter == env;
                  final count = envCounts[env] ?? 0;
                  return Padding(
                    padding: const EdgeInsets.only(right: 6),
                    child: FilterChip(
                      key: Key('env_filter_$env'),
                      label: _ChipCountLabel(
                        label: env,
                        count: count,
                        selected: selected,
                      ),
                      selected: selected,
                      onSelected: (_) =>
                          onEnvChanged(selected ? null : env),
                    ),
                  );
                }),
                if (projectGroups.isNotEmpty) ...[
                  Container(
                    width: 1,
                    height: 22,
                    margin: const EdgeInsets.symmetric(horizontal: 6),
                    color: border,
                  ),
                  PopupMenuButton<String>(
                    key: const Key('all_project_filter_btn'),
                    tooltip: '按项目筛选',
                    onSelected: (val) {
                      onProjectChanged(val == '__all__' ? null : val);
                    },
                    itemBuilder: (ctx) => [
                      const PopupMenuItem<String>(
                        value: '__all__',
                        child: Text('全部项目'),
                      ),
                      ...projectGroups.map(
                        (g) => PopupMenuItem<String>(
                          value: g.key,
                          child: Text('${g.displayName} (${g.items.length})'),
                        ),
                      ),
                    ],
                    child: Container(
                      padding: const EdgeInsets.symmetric(
                        horizontal: 10,
                        vertical: 7,
                      ),
                      decoration: BoxDecoration(
                        color: projectFilter != null
                            ? accentSoft
                            : VeylTheme.surfaceOf(context),
                        borderRadius: BorderRadius.circular(8),
                        border: Border.all(
                          color: projectFilter != null ? accent : border,
                        ),
                      ),
                      child: Row(
                        mainAxisSize: MainAxisSize.min,
                        children: [
                          Icon(
                            Icons.workspaces_outlined,
                            size: 15,
                            color: projectFilter != null
                                ? accent
                                : VeylTheme.mutedOf(context),
                          ),
                          const SizedBox(width: 6),
                          Text(
                            _projectLabel(),
                            style: TextStyle(
                              fontSize: 12.5,
                              fontWeight: FontWeight.w600,
                              color: projectFilter != null ? accent : null,
                            ),
                          ),
                          const SizedBox(width: 2),
                          const Icon(Icons.arrow_drop_down, size: 18),
                        ],
                      ),
                    ),
                  ),
                ],
              ],
            ),
          ),
        ],
      ),
    );
  }
}

class _ProjectSearchBar extends StatelessWidget {
  const _ProjectSearchBar({
    required this.searchCtrl,
    required this.onQueryChanged,
    required this.onAddPressed,
  });

  final TextEditingController searchCtrl;
  final ValueChanged<String> onQueryChanged;
  final VoidCallback onAddPressed;

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: const EdgeInsets.fromLTRB(16, 10, 16, 8),
      child: Row(
        children: [
          Expanded(
            child: TextField(
              key: const Key('project_search_field'),
              controller: searchCtrl,
              onChanged: onQueryChanged,
              decoration: InputDecoration(
                hintText: '搜索项目、密钥名称或仓库...',
                prefixIcon: const Icon(Icons.search, size: 20),
                suffixIcon: searchCtrl.text.isEmpty
                    ? null
                    : IconButton(
                        icon: const Icon(Icons.clear, size: 18),
                        onPressed: () {
                          searchCtrl.clear();
                          onQueryChanged('');
                        },
                      ),
              ),
            ),
          ),
          const SizedBox(width: 10),
          FilledButton.icon(
            key: const Key('project_new_btn'),
            onPressed: onAddPressed,
            icon: const Icon(Icons.add, size: 18),
            label: const Text('新增'),
          ),
        ],
      ),
    );
  }
}

class _ProjectListPane extends StatelessWidget {
  const _ProjectListPane({
    required this.groups,
    required this.selectedKey,
    required this.onSelectGroup,
  });

  final List<ProjectGroup> groups;
  final String? selectedKey;
  final ValueChanged<ProjectGroup> onSelectGroup;

  @override
  Widget build(BuildContext context) {
    final border = VeylTheme.borderOf(context);
    final muted = VeylTheme.mutedOf(context);
    final accent = VeylTheme.accentOf(context);
    final accentSoft = VeylTheme.accentSoftOf(context);

    return ListView.separated(
      padding: const EdgeInsets.fromLTRB(16, 4, 16, 20),
      itemCount: groups.length,
      separatorBuilder: (_, _) => const SizedBox(height: 8),
      itemBuilder: (context, idx) {
        final g = groups[idx];
        final selected = selectedKey == g.key;
        final orderedEnvs = ['prod', 'staging', 'dev']
            .where((e) => (g.envCounts[e] ?? 0) > 0)
            .toList();

        return InkWell(
          key: Key('project_card_${g.key}'),
          borderRadius: BorderRadius.circular(12),
          onTap: () => onSelectGroup(g),
          child: Container(
            padding: const EdgeInsets.all(14),
            decoration: BoxDecoration(
              color: selected ? accentSoft : VeylTheme.surfaceOf(context),
              borderRadius: BorderRadius.circular(12),
              border: Border.all(
                color: selected ? accent : border,
                width: selected ? 1.5 : 1,
              ),
            ),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Row(
                  children: [
                    Container(
                      width: 34,
                      height: 34,
                      decoration: BoxDecoration(
                        color: accentSoft,
                        borderRadius: BorderRadius.circular(9),
                      ),
                      child: Icon(
                        g.isUnassigned
                            ? Icons.inbox_outlined
                            : Icons.workspaces_outlined,
                        size: 18,
                        color: accent,
                      ),
                    ),
                    const SizedBox(width: 10),
                    Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Text(
                            g.displayName,
                            style: const TextStyle(
                              fontWeight: FontWeight.w700,
                              fontSize: 14.5,
                            ),
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                          ),
                          if (g.primaryRepo != null)
                            Text(
                              g.primaryRepo!,
                              style: TextStyle(fontSize: 11.5, color: muted),
                              maxLines: 1,
                              overflow: TextOverflow.ellipsis,
                            ),
                        ],
                      ),
                    ),
                    const SizedBox(width: 8),
                    Container(
                      padding: const EdgeInsets.symmetric(
                        horizontal: 8,
                        vertical: 3,
                      ),
                      decoration: BoxDecoration(
                        color: accentSoft,
                        borderRadius: BorderRadius.circular(99),
                      ),
                      child: Text(
                        '${g.items.length}',
                        style: TextStyle(
                          fontSize: 11.5,
                          fontWeight: FontWeight.w700,
                          color: accent,
                        ),
                      ),
                    ),
                  ],
                ),
                if (orderedEnvs.isNotEmpty) ...[
                  const SizedBox(height: 8),
                  Wrap(
                    spacing: 6,
                    runSpacing: 4,
                    children: orderedEnvs
                        .map(
                          (e) => _EnvBadge(
                            env: e,
                            count: g.envCounts[e],
                          ),
                        )
                        .toList(),
                  ),
                ],
              ],
            ),
          ),
        );
      },
    );
  }
}

class _ProjectDetailPane extends StatefulWidget {
  const _ProjectDetailPane({
    required this.ctrl,
    required this.group,
    required this.onTapSecret,
  });

  final VaultController ctrl;
  final ProjectGroup group;
  final ValueChanged<ItemSummary> onTapSecret;

  @override
  State<_ProjectDetailPane> createState() => _ProjectDetailPaneState();
}

class _ProjectDetailPaneState extends State<_ProjectDetailPane> {
  String? _envFilter;
  String? _kindFilter;

  @override
  void didUpdateWidget(covariant _ProjectDetailPane oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.group.key != widget.group.key) {
      _envFilter = null;
      _kindFilter = null;
    }
  }

  String _kindBreakdown(ProjectGroup g) {
    const labels = [
      ('api_secret', 'API 密钥'),
      ('env_bundle', '环境变量集'),
      ('login', '网页账密'),
      ('ssh_key', 'SSH 密钥'),
      ('secure_note', '安全笔记'),
      ('secure_file', '安全文件'),
    ];
    final parts = <String>[];
    for (final entry in labels) {
      final count = g.kindCounts[entry.$1] ?? 0;
      if (count > 0) parts.add('${entry.$2} $count');
    }
    return parts.join(' · ');
  }

  @override
  Widget build(BuildContext context) {
    final g = widget.group;
    final ctrl = widget.ctrl;
    final border = VeylTheme.borderOf(context);
    final muted = VeylTheme.mutedOf(context);
    final surface = VeylTheme.surfaceOf(context);
    final accent = VeylTheme.accentOf(context);
    final accentSoft = VeylTheme.accentSoftOf(context);

    final filtered = g.items.where((it) {
      if (_envFilter != null && (it.env?.toLowerCase() ?? '') != _envFilter) {
        return false;
      }
      if (_kindFilter != null && it.kind != _kindFilter) return false;
      return true;
    }).toList();

    final projEnvBase =
        g.items.where((it) => _kindFilter == null || it.kind == _kindFilter);
    final projEnvCounts = <String, int>{};
    var projEnvTotal = 0;
    for (final it in projEnvBase) {
      projEnvTotal++;
      final e = it.env?.toLowerCase();
      if (e != null && e.isNotEmpty) {
        projEnvCounts[e] = (projEnvCounts[e] ?? 0) + 1;
      }
    }
    final projKindBase = g.items.where(
      (it) => _envFilter == null || (it.env?.toLowerCase() ?? '') == _envFilter,
    );
    final projKindCounts = <String, int>{};
    var projKindTotal = 0;
    for (final it in projKindBase) {
      projKindTotal++;
      projKindCounts[it.kind] = (projKindCounts[it.kind] ?? 0) + 1;
    }

    final breakdown = _kindBreakdown(g);
    const kindFilters = [
      (null, '全部类型'),
      ('api_secret', 'API 密钥'),
      ('env_bundle', '.env'),
      ('login', '网页登录'),
      ('ssh_key', 'SSH'),
      ('secure_note', '笔记'),
      ('secure_file', '安全文件'),
    ];

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Padding(
          padding: const EdgeInsets.fromLTRB(16, 8, 16, 8),
          child: Container(
            padding: const EdgeInsets.all(16),
            decoration: BoxDecoration(
              color: surface,
              borderRadius: BorderRadius.circular(14),
              border: Border.all(color: border),
            ),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Row(
                  children: [
                    Container(
                      width: 38,
                      height: 38,
                      decoration: BoxDecoration(
                        color: accentSoft,
                        borderRadius: BorderRadius.circular(10),
                      ),
                      child: Icon(
                        g.isUnassigned
                            ? Icons.inbox_outlined
                            : Icons.workspaces_outlined,
                        color: accent,
                        size: 20,
                      ),
                    ),
                    const SizedBox(width: 12),
                    Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Text(
                            g.displayName,
                            style: Theme.of(context)
                                .textTheme
                                .titleMedium
                                ?.copyWith(fontWeight: FontWeight.w700),
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                          ),
                          Text(
                            breakdown.isEmpty
                                ? '共 ${g.items.length} 条密钥'
                                : '共 ${g.items.length} 条 · $breakdown',
                            style: TextStyle(fontSize: 12, color: muted),
                          ),
                        ],
                      ),
                    ),
                  ],
                ),
                if (g.gitRepos.isNotEmpty) ...[
                  const SizedBox(height: 8),
                  Row(
                    children: [
                      Icon(Icons.link, size: 15, color: muted),
                      const SizedBox(width: 6),
                      Expanded(
                        child: Text(
                          g.gitRepos.join(', '),
                          style: TextStyle(fontSize: 12, color: muted),
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                        ),
                      ),
                    ],
                  ),
                ],
                const SizedBox(height: 12),
                Wrap(
                  spacing: 8,
                  runSpacing: 8,
                  children: [
                    FilledButton.icon(
                      key: const Key('project_add_secret_btn'),
                      onPressed: () => showAddOrEditItemSheet(
                        context,
                        ctrl,
                        initialProject: g.projectName,
                        initialRepoId: g.primaryRepo,
                      ),
                      icon: const Icon(Icons.add, size: 17),
                      label: const Text('在此项目新增'),
                    ),
                    if (!g.isUnassigned) ...[
                      OutlinedButton.icon(
                        key: const Key('project_import_env_btn'),
                        onPressed: () => showProjectImportEnvSheet(
                          context,
                          ctrl,
                          projectName: g.displayName,
                          repoId: g.primaryRepo,
                        ),
                        icon: const Icon(Icons.upload_file_outlined, size: 17),
                        label: const Text('导入 .env'),
                      ),
                      OutlinedButton.icon(
                        key: const Key('project_share_btn'),
                        onPressed: () => showProjectShareSheet(
                          context,
                          ctrl,
                          projectName: g.displayName,
                          repoId: g.primaryRepo,
                        ),
                        icon: const Icon(Icons.ios_share_outlined, size: 17),
                        label: const Text('一键分享'),
                      ),
                    ],
                  ],
                ),
              ],
            ),
          ),
        ),
        Padding(
          padding: const EdgeInsets.fromLTRB(16, 0, 16, 8),
          child: SingleChildScrollView(
            scrollDirection: Axis.horizontal,
            child: Row(
              children: [
                ...[
                  (null, '全部环境', 'proj_env_all'),
                  ('dev', 'dev', 'proj_env_dev'),
                  ('staging', 'staging', 'proj_env_staging'),
                  ('prod', 'prod', 'proj_env_prod'),
                ].map((e) {
                  final selected = _envFilter == e.$1;
                  final count =
                      e.$1 == null ? projEnvTotal : (projEnvCounts[e.$1] ?? 0);
                  return Padding(
                    padding: const EdgeInsets.only(right: 6),
                    child: ChoiceChip(
                      key: Key(e.$3),
                      label: _ChipCountLabel(
                        label: e.$2,
                        count: count,
                        selected: selected,
                      ),
                      selected: selected,
                      onSelected: (_) => setState(() => _envFilter = e.$1),
                    ),
                  );
                }),
                Container(
                  width: 1,
                  height: 22,
                  margin: const EdgeInsets.symmetric(horizontal: 6),
                  color: border,
                ),
                ...kindFilters.map((k) {
                  final selected = _kindFilter == k.$1;
                  final count = k.$1 == null
                      ? projKindTotal
                      : (projKindCounts[k.$1] ?? 0);
                  return Padding(
                    padding: const EdgeInsets.only(right: 6),
                    child: ChoiceChip(
                      label: _ChipCountLabel(
                        label: k.$2,
                        count: count,
                        selected: selected,
                      ),
                      selected: selected,
                      onSelected: (_) => setState(() => _kindFilter = k.$1),
                    ),
                  );
                }),
              ],
            ),
          ),
        ),
        Expanded(
          child: filtered.isEmpty
              ? _NoMatchFilterState(
                  message: g.items.isEmpty
                      ? '此项目暂无密钥'
                      : '当前环境或类型下暂无密钥',
                  onClear: g.items.isEmpty
                      ? null
                      : () => setState(() {
                            _envFilter = null;
                            _kindFilter = null;
                          }),
                )
              : _ItemListPane(
                  items: filtered,
                  selectedItemId: ctrl.selectedItemId,
                  onTapItem: widget.onTapSecret,
                ),
        ),
      ],
    );
  }
}

class _EmptyVaultState extends StatelessWidget {
  const _EmptyVaultState({required this.ctrl});
  final VaultController ctrl;

  @override
  Widget build(BuildContext context) {
    final muted = VeylTheme.mutedOf(context);
    return Center(
      child: SingleChildScrollView(
        padding: const EdgeInsets.all(24),
        child: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 420),
          child: Column(
            children: [
              Icon(Icons.lock_open_outlined, size: 44, color: muted),
              const SizedBox(height: 12),
              Text(
                '暂无加密凭证',
                style: Theme.of(context).textTheme.titleMedium?.copyWith(
                      fontWeight: FontWeight.w700,
                    ),
              ),
              const SizedBox(height: 6),
              Text(
                '您可以手动新增网页密码、API 密钥或 .env，也可以一键生成包含 GitHub 登录+TOTP、Stripe、OpenAI 与 Git 仓库绑定的 4 条真实演示凭证。',
                textAlign: TextAlign.center,
                style: TextStyle(color: muted, fontSize: 13),
              ),
              const SizedBox(height: 16),
              Wrap(
                spacing: 10,
                runSpacing: 10,
                alignment: WrapAlignment.center,
                children: [
                  FilledButton.icon(
                    onPressed: () => ctrl.seedDemoWorkspace(),
                    icon: const Icon(Icons.auto_awesome_outlined, size: 18),
                    label: const Text('一键导入 4 条演示凭证'),
                  ),
                  OutlinedButton.icon(
                    onPressed: () => showAddOrEditItemSheet(context, ctrl),
                    icon: const Icon(Icons.add, size: 18),
                    label: const Text('手动新增'),
                  ),
                ],
              ),
            ],
          ),
        ),
      ),
    );
  }
}

class _NoMatchFilterState extends StatelessWidget {
  const _NoMatchFilterState({required this.message, this.onClear});
  final String message;
  final VoidCallback? onClear;

  @override
  Widget build(BuildContext context) {
    final muted = VeylTheme.mutedOf(context);
    return Center(
      child: SingleChildScrollView(
        padding: const EdgeInsets.all(24),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            Icon(Icons.filter_alt_off_outlined, size: 38, color: muted),
            const SizedBox(height: 10),
            Text(
              message,
              style: TextStyle(color: muted, fontSize: 13.5),
            ),
            if (onClear != null) ...[
              const SizedBox(height: 12),
              OutlinedButton.icon(
                key: const Key('clear_filters_btn'),
                onPressed: onClear,
                icon: const Icon(Icons.clear_all, size: 18),
                label: const Text('清空筛选'),
              ),
            ],
          ],
        ),
      ),
    );
  }
}

class _ItemListPane extends StatelessWidget {
  const _ItemListPane({
    required this.items,
    required this.selectedItemId,
    required this.onTapItem,
  });

  final List<ItemSummary> items;
  final String? selectedItemId;
  final ValueChanged<ItemSummary> onTapItem;

  @override
  Widget build(BuildContext context) {
    return ListView.separated(
      padding: const EdgeInsets.fromLTRB(16, 4, 16, 20),
      itemCount: items.length,
      separatorBuilder: (_, _) => const SizedBox(height: 8),
      itemBuilder: (context, idx) {
        final item = items[idx];
        return _ItemCard(
          item: item,
          selected: item.itemId == selectedItemId,
          onTap: () => onTapItem(item),
        );
      },
    );
  }
}

class _ItemCard extends StatelessWidget {
  const _ItemCard({
    required this.item,
    required this.selected,
    required this.onTap,
  });

  final ItemSummary item;
  final bool selected;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    final border = VeylTheme.borderOf(context);
    final muted = VeylTheme.mutedOf(context);
    final accent = VeylTheme.accentOf(context);
    final accentSoft = VeylTheme.accentSoftOf(context);
    final effProject = item.effectiveProject;

    final subParts = <String>[
      item.kindLabel,
      if (item.isSshHost && (item.username?.isNotEmpty ?? false))
        item.username!,
      if (item.fileName != null && item.fileName!.isNotEmpty) item.fileName!,
      if (item.gitRepos.isNotEmpty) item.gitRepos.first,
      if (item.allowedHosts.isNotEmpty) item.allowedHosts.first,
      if (!item.isSshHost && item.username != null && item.username!.isNotEmpty)
        item.username!,
    ];
    final extraAttachCount = item.kind == 'secure_file'
        ? (item.attachmentCount - 1).clamp(0, 999)
        : item.attachmentCount;

    return InkWell(
      borderRadius: BorderRadius.circular(12),
      onTap: onTap,
      child: Container(
        padding: const EdgeInsets.all(14),
        decoration: BoxDecoration(
          color: selected ? accentSoft : VeylTheme.surfaceOf(context),
          borderRadius: BorderRadius.circular(12),
          border: Border.all(
            color: selected ? accent : border,
            width: selected ? 1.5 : 1,
          ),
        ),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                _KindIconBadge(kind: item.kind, isSshHost: item.isSshHost),
                const SizedBox(width: 12),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        item.title,
                        style: const TextStyle(
                          fontWeight: FontWeight.w600,
                          fontSize: 14,
                        ),
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                      ),
                      const SizedBox(height: 3),
                      Text(
                        subParts.join(' · '),
                        style: TextStyle(fontSize: 12, color: muted),
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                      ),
                    ],
                  ),
                ),
                const SizedBox(width: 8),
                _TrustBadge(vaultType: item.vaultType),
              ],
            ),
            if (effProject != null ||
                item.env != null ||
                item.fileSize != null ||
                extraAttachCount > 0) ...[
              const SizedBox(height: 8),
              Wrap(
                spacing: 6,
                runSpacing: 4,
                children: [
                  if (effProject != null)
                    Container(
                      padding: const EdgeInsets.symmetric(
                        horizontal: 7,
                        vertical: 2,
                      ),
                      decoration: BoxDecoration(
                        color: accentSoft,
                        borderRadius: BorderRadius.circular(6),
                      ),
                      child: Row(
                        mainAxisSize: MainAxisSize.min,
                        children: [
                          Icon(
                            Icons.folder_outlined,
                            size: 12,
                            color: accent,
                          ),
                          const SizedBox(width: 4),
                          Text(
                            effProject,
                            style: TextStyle(
                              fontSize: 11,
                              fontWeight: FontWeight.w600,
                              color: accent,
                            ),
                          ),
                        ],
                      ),
                    ),
                  if (item.env != null) _EnvBadge(env: item.env!),
                  if (item.kind == 'secure_file' && item.fileSize != null)
                    Container(
                      padding: const EdgeInsets.symmetric(
                        horizontal: 7,
                        vertical: 2,
                      ),
                      decoration: BoxDecoration(
                        color: VeylTheme.surfaceOf(context),
                        borderRadius: BorderRadius.circular(6),
                        border: Border.all(color: border),
                      ),
                      child: Text(
                        formatByteSize(item.fileSize!),
                        style: TextStyle(
                          fontSize: 11,
                          fontWeight: FontWeight.w600,
                          color: muted,
                        ),
                      ),
                    ),
                  if (extraAttachCount > 0)
                    Container(
                      padding: const EdgeInsets.symmetric(
                        horizontal: 7,
                        vertical: 2,
                      ),
                      decoration: BoxDecoration(
                        color: VeylTheme.surfaceOf(context),
                        borderRadius: BorderRadius.circular(6),
                        border: Border.all(color: border),
                      ),
                      child: Row(
                        mainAxisSize: MainAxisSize.min,
                        children: [
                          Icon(Icons.attach_file, size: 11.5, color: muted),
                          const SizedBox(width: 3),
                          Text(
                            '$extraAttachCount 附件',
                            style: TextStyle(
                              fontSize: 11,
                              fontWeight: FontWeight.w600,
                              color: muted,
                            ),
                          ),
                        ],
                      ),
                    ),
                ],
              ),
            ],
          ],
        ),
      ),
    );
  }
}

class _EnvBadge extends StatelessWidget {
  const _EnvBadge({required this.env, this.count});
  final String env;
  final int? count;

  @override
  Widget build(BuildContext context) {
    final norm = env.toLowerCase();
    final (fg, bg) = switch (norm) {
      'prod' => (
          VeylTheme.dangerFgOf(context),
          VeylTheme.dangerBgOf(context),
        ),
      'staging' => (
          VeylTheme.warnFgOf(context),
          VeylTheme.warnBgOf(context),
        ),
      _ => (
          VeylTheme.successFgOf(context),
          VeylTheme.successBgOf(context),
        ),
    };
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 7, vertical: 2),
      decoration: BoxDecoration(
        color: bg,
        borderRadius: BorderRadius.circular(6),
      ),
      child: Text(
        count != null ? '$norm $count' : norm,
        style: TextStyle(
          fontSize: 11,
          fontWeight: FontWeight.w600,
          color: fg,
        ),
      ),
    );
  }
}

class _KindIconBadge extends StatelessWidget {
  const _KindIconBadge({required this.kind, this.isSshHost = false});
  final String kind;
  final bool isSshHost;

  @override
  Widget build(BuildContext context) {
    final icon = isSshHost
        ? Icons.terminal_outlined
        : switch (kind) {
            'login' => Icons.language_outlined,
            'api_secret' => Icons.vpn_key_outlined,
            'env_bundle' => Icons.layers_outlined,
            'ssh_key' => Icons.terminal_outlined,
            'secure_file' => Icons.insert_drive_file_outlined,
            'oauth' || 'oauth_credential' => Icons.verified_outlined,
            _ => Icons.description_outlined,
          };
    return Container(
      width: 36,
      height: 36,
      decoration: BoxDecoration(
        color: VeylTheme.accentSoftOf(context),
        borderRadius: BorderRadius.circular(10),
      ),
      child: Icon(icon, size: 18, color: VeylTheme.accentOf(context)),
    );
  }
}

class _TrustBadge extends StatelessWidget {
  const _TrustBadge({required this.vaultType});
  final String vaultType;

  @override
  Widget build(BuildContext context) {
    final (label, fg, bg) = switch (vaultType) {
      'SharedIn' => (
          '分享',
          VeylTheme.warnFgOf(context),
          VeylTheme.warnBgOf(context),
        ),
      'Team' => (
          '团队',
          VeylTheme.accentOf(context),
          VeylTheme.accentSoftOf(context),
        ),
      _ => (
          '个人',
          VeylTheme.successFgOf(context),
          VeylTheme.successBgOf(context),
        ),
    };
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
      decoration: BoxDecoration(
        color: bg,
        borderRadius: BorderRadius.circular(99),
      ),
      child: Text(
        label,
        style: TextStyle(fontSize: 11, fontWeight: FontWeight.w600, color: fg),
      ),
    );
  }
}

class _DetailContainer extends StatefulWidget {
  const _DetailContainer({required this.ctrl, this.onOpenProject});
  final VaultController ctrl;
  final ValueChanged<String>? onOpenProject;

  @override
  State<_DetailContainer> createState() => _DetailContainerState();
}

class _DetailContainerState extends State<_DetailContainer> {
  final Set<String> _revealedKeys = {};

  void _toggleReveal(String key) {
    setState(() {
      if (!_revealedKeys.add(key)) {
        _revealedKeys.remove(key);
      }
    });
  }

  String? _effectiveProjectFromPayload(Map<String, dynamic> payload) {
    final explicit = (payload['project'] as String?)?.trim();
    if (explicit != null && explicit.isNotEmpty) return explicit;
    final repos = payload['git_repos'] as List? ?? const [];
    if (repos.isNotEmpty && repos.first is Map) {
      var r = ((repos.first as Map)['repo_id'] as String? ?? '').trim();
      while (r.endsWith('/')) {
        r = r.substring(0, r.length - 1);
      }
      if (r.endsWith('.git')) {
        r = r.substring(0, r.length - 4);
      }
      final idx = r.lastIndexOf('/');
      final tail = (idx >= 0 ? r.substring(idx + 1) : r).trim();
      if (tail.isNotEmpty) return tail;
    }
    return null;
  }

  Future<void> _confirmDelete(BuildContext context, String title) async {
    final ok = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: const Text('删除加密条目？'),
        content: Text('确定删除「$title」吗？操作将永久写入 SHA-256 审计日志。'),
        actions: [
          TextButton(
            onPressed: () => Navigator.of(ctx).pop(false),
            child: const Text('取消'),
          ),
          FilledButton(
            onPressed: () => Navigator.of(ctx).pop(true),
            child: const Text('删除'),
          ),
        ],
      ),
    );
    if (ok == true) {
      await widget.ctrl.deleteSelectedItem();
    }
  }

  @override
  Widget build(BuildContext context) {
    final ctrl = widget.ctrl;
    final payload = ctrl.selectedItemPayload;
    final itemId = ctrl.selectedItemId;
    final muted = VeylTheme.mutedOf(context);
    final accent = VeylTheme.accentOf(context);
    final accentSoft = VeylTheme.accentSoftOf(context);

    if (payload == null || itemId == null) {
      return Center(
        child: Text(
          '点击左侧凭证查看解密详情、TOTP 验证码或 Agent 策略',
          style: TextStyle(color: muted, fontSize: 13.5),
        ),
      );
    }

    final kind = payload['kind'] as String? ?? 'unknown';
    final title = payload['title'] as String? ?? '未命名';
    final tags = (payload['tags'] as List? ?? const []).cast<Object?>();
    final isSharedIn = ctrl.items.any(
      (it) => it.itemId == itemId && it.vaultType == 'SharedIn',
    );
    final effProject = _effectiveProjectFromPayload(payload);

    return SingleChildScrollView(
      padding: const EdgeInsets.all(20),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          if (isSharedIn) ...[
            Container(
              padding: const EdgeInsets.all(10),
              margin: const EdgeInsets.only(bottom: 12),
              decoration: BoxDecoration(
                color: VeylColors.warnBg,
                borderRadius: BorderRadius.circular(10),
              ),
              child: const Row(
                children: [
                  Icon(Icons.shield_outlined, size: 18, color: VeylColors.warnFg),
                  SizedBox(width: 8),
                  Expanded(
                    child: Text(
                      '来自他人分享的独立快照（SharedIn 隔离层）· 原密钥更新不会同步至此副本',
                      style: TextStyle(
                        fontSize: 12,
                        fontWeight: FontWeight.w600,
                        color: VeylColors.warnFg,
                      ),
                    ),
                  ),
                ],
              ),
            ),
          ],
          Wrap(
            spacing: 10,
            runSpacing: 10,
            crossAxisAlignment: WrapCrossAlignment.center,
            alignment: WrapAlignment.spaceBetween,
            children: [
              Row(
                mainAxisSize: MainAxisSize.min,
                children: [
                  _KindIconBadge(kind: kind),
                  const SizedBox(width: 12),
                  Flexible(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text(
                          title,
                          style: Theme.of(context).textTheme.titleLarge?.copyWith(
                                fontWeight: FontWeight.w700,
                              ),
                        ),
                        Text(
                          'ID: $itemId',
                          style: TextStyle(fontSize: 11.5, color: muted),
                          overflow: TextOverflow.ellipsis,
                        ),
                      ],
                    ),
                  ),
                ],
              ),
              Row(
                mainAxisSize: MainAxisSize.min,
                children: [
                  FilledButton.tonalIcon(
                    key: const Key('vault_share_item_btn'),
                    onPressed: () => showShareItemSheet(
                      context,
                      ctrl,
                      itemId: itemId,
                      itemTitle: title,
                    ),
                    icon: const Icon(Icons.ios_share, size: 16),
                    label: const Text('分享'),
                  ),
                  const SizedBox(width: 6),
                  OutlinedButton.icon(
                    onPressed: () => showAddOrEditItemSheet(
                      context,
                      ctrl,
                      existingItemId: itemId,
                      existingPayload: payload,
                    ),
                    icon: const Icon(Icons.edit_outlined, size: 16),
                    label: const Text('编辑'),
                  ),
                  const SizedBox(width: 6),
                  IconButton(
                    tooltip: '删除条目',
                    onPressed: () => _confirmDelete(context, title),
                    icon: Icon(
                      Icons.delete_outline,
                      color: VeylTheme.dangerFgOf(context),
                    ),
                  ),
                ],
              ),
            ],
          ),
          if (effProject != null || tags.isNotEmpty) ...[
            const SizedBox(height: 12),
            Wrap(
              spacing: 6,
              runSpacing: 6,
              children: [
                if (effProject != null)
                  ActionChip(
                    key: const Key('detail_project_chip'),
                    avatar: Icon(
                      Icons.workspaces_outlined,
                      size: 15,
                      color: accent,
                    ),
                    backgroundColor: accentSoft,
                    label: Text(
                      '项目: $effProject',
                      style: TextStyle(
                        fontSize: 11.5,
                        fontWeight: FontWeight.w600,
                        color: accent,
                      ),
                    ),
                    visualDensity: VisualDensity.compact,
                    onPressed: widget.onOpenProject == null
                        ? null
                        : () => widget.onOpenProject!(effProject),
                  ),
                ...tags.map(
                  (t) => Chip(
                    label: Text('$t', style: const TextStyle(fontSize: 11.5)),
                    visualDensity: VisualDensity.compact,
                  ),
                ),
              ],
            ),
          ],
          const SizedBox(height: 16),
          if (kind == 'login') ...[
            if (tags.contains('ssh-host')) ...[
              _FieldCard(
                label: 'SSH 用户名',
                value: payload['username'] as String? ?? '-',
                onCopy: () => ctrl.copySensitive(
                  payload['username'] as String? ?? '',
                  label: 'SSH 用户名',
                ),
              ),
              const SizedBox(height: 10),
              () {
                var sshAlias = '';
                for (final rawTag in tags) {
                  final ts = '$rawTag';
                  if (ts.startsWith('ssh-host:')) {
                    sshAlias = ts.substring('ssh-host:'.length);
                    break;
                  }
                }
                for (final rawTag in tags) {
                  final ts = '$rawTag';
                  if (ts != 'ssh' &&
                      ts != 'ssh-host' &&
                      !ts.startsWith('ssh-host:') &&
                      (sshAlias.isEmpty ||
                          ts.toLowerCase() == sshAlias.toLowerCase())) {
                    sshAlias = ts;
                    break;
                  }
                }
                if (sshAlias.isEmpty) {
                  sshAlias = title.replaceFirst('SSH 账户 · ', '').trim();
                }
                return _FieldCard(
                  label: '快捷连接命令',
                  value: 'ssh $sshAlias',
                  onCopy: () => ctrl.copySensitive(
                    'ssh $sshAlias',
                    label: 'SSH 命令',
                  ),
                );
              }(),
              if ((payload['password'] as String? ?? '').isNotEmpty) ...[
                const SizedBox(height: 10),
                _SecretFieldCard(
                  label: '登录密码',
                  value: payload['password'] as String? ?? '',
                  revealed: _revealedKeys.contains('login_pw_$itemId'),
                  onToggleReveal: () => _toggleReveal('login_pw_$itemId'),
                  onCopy: () => ctrl.copySensitive(
                    payload['password'] as String? ?? '',
                    label: '登录密码',
                  ),
                ),
              ],
              if ((payload['uris'] as List? ?? const []).isNotEmpty) ...[
                const SizedBox(height: 10),
                _FieldCard(
                  label: 'SSH 连接地址',
                  value: (payload['uris'] as List)
                      .map((u) => '${(u as Map)['uri']}')
                      .join('\n'),
                  onCopy: () => ctrl.copySensitive(
                    '${((payload['uris'] as List).first as Map)['uri']}',
                    label: 'SSH 连接地址',
                  ),
                ),
              ],
              if (payload['notes'] != null &&
                  (payload['notes'] as String).isNotEmpty) ...[
                const SizedBox(height: 10),
                _SectionCard(
                  title: 'SSH 配置与命令',
                  child: SelectableText(payload['notes'] as String),
                ),
              ],
            ] else ...[
              _FieldCard(
                label: '用户名',
                value: payload['username'] as String? ?? '',
                onCopy: () => ctrl.copySensitive(
                  payload['username'] as String? ?? '',
                  label: '用户名',
                ),
              ),
              const SizedBox(height: 10),
              _SecretFieldCard(
                label: '登录密码',
                value: payload['password'] as String? ?? '',
                revealed: _revealedKeys.contains('login_pw_$itemId'),
                onToggleReveal: () => _toggleReveal('login_pw_$itemId'),
                onCopy: () => ctrl.copySensitive(
                  payload['password'] as String? ?? '',
                  label: '登录密码',
                ),
              ),
              if (payload['totp'] is Map) ...[
                const SizedBox(height: 10),
                _LiveTotpCard(
                  ctrl: ctrl,
                  itemId: itemId,
                  title: title,
                  secretB32:
                      (payload['totp'] as Map)['secret_b32'] as String? ?? '',
                  digits:
                      ((payload['totp'] as Map)['digits'] as num?)?.toInt() ?? 6,
                  period:
                      ((payload['totp'] as Map)['period'] as num?)?.toInt() ?? 30,
                  algorithm:
                      (payload['totp'] as Map)['algorithm'] as String? ?? 'SHA1',
                ),
              ],
              if ((payload['uris'] as List? ?? const []).isNotEmpty) ...[
                const SizedBox(height: 10),
                _SectionCard(
                  title: '关联网址',
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: (payload['uris'] as List)
                        .map((u) => SelectableText('${(u as Map)['uri']}'))
                        .toList(),
                  ),
                ),
              ],
              if (payload['notes'] != null &&
                  (payload['notes'] as String).isNotEmpty) ...[
                const SizedBox(height: 10),
                _SectionCard(
                  title: '备注',
                  child: SelectableText(payload['notes'] as String),
                ),
              ],
            ],
          ] else if (kind == 'api_secret') ...[
            _FieldCard(
              label: '环境变量 / 环境',
              value:
                  '${payload['env_var'] ?? ''} (${payload['env'] ?? 'dev'})',
              onCopy: () => ctrl.copySensitive(
                payload['env_var'] as String? ?? '',
                label: '变量名',
              ),
            ),
            const SizedBox(height: 10),
            _SecretFieldCard(
              label: '真实密钥值（Agent 不可见，仅代理内存注入）',
              value: payload['value'] as String? ?? '',
              revealed: _revealedKeys.contains('api_$itemId'),
              onToggleReveal: () => _toggleReveal('api_$itemId'),
              onCopy: () => ctrl.copySensitive(
                payload['value'] as String? ?? '',
                label: 'API 密钥',
              ),
            ),
            const SizedBox(height: 10),
            _SectionCard(
              title: '防外泄出口白名单与 Git 绑定',
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(
                    '允许 Hosts: ${(payload['allowed_hosts'] as List? ?? const []).join(', ')}',
                  ),
                  const SizedBox(height: 6),
                  Text(
                    '风险等级: ${payload['risk_tier'] ?? 'medium'} · 策略规则数: ${(payload['rules'] as List? ?? const []).length}',
                  ),
                  if ((payload['git_repos'] as List? ?? const []).isNotEmpty)
                    Padding(
                      padding: const EdgeInsets.only(top: 6),
                      child: Text(
                        'Git 仓库: ${(payload['git_repos'] as List).map((r) => (r as Map)['repo_id']).join(', ')}',
                      ),
                    ),
                ],
              ),
            ),
          ] else if (kind == 'env_bundle') ...[
            _SectionCard(
              title:
                  '项目 ${payload['project'] ?? ''} · 环境 ${payload['env'] ?? ''}',
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  if ((payload['git_repos'] as List? ?? const []).isNotEmpty)
                    Padding(
                      padding: const EdgeInsets.only(bottom: 10),
                      child: Text(
                        '绑定仓库: ${(payload['git_repos'] as List).map((r) => (r as Map)['repo_id']).join(', ')}',
                        style: const TextStyle(fontWeight: FontWeight.w600),
                      ),
                    ),
                  ...(payload['entries'] as List? ?? const []).map((e) {
                    final m = e as Map;
                    final k = m['key'] as String? ?? '';
                    final v = m['value'] as String? ?? '';
                    final isSec = m['secret'] as bool? ?? false;
                    final rev = _revealedKeys.contains('env_${itemId}_$k');
                    return Padding(
                      padding: const EdgeInsets.only(bottom: 8),
                      child: Row(
                        children: [
                          Expanded(
                            child: Text(
                              '$k = ${isSec && !rev ? '••••••••' : v}',
                              style: const TextStyle(
                                fontFamily: 'monospace',
                                fontSize: 12.5,
                              ),
                            ),
                          ),
                          if (isSec)
                            IconButton(
                              icon: Icon(
                                rev
                                    ? Icons.visibility_off_outlined
                                    : Icons.visibility_outlined,
                                size: 17,
                              ),
                              onPressed: () =>
                                  _toggleReveal('env_${itemId}_$k'),
                            ),
                          IconButton(
                            icon: const Icon(Icons.copy, size: 17),
                            onPressed: () =>
                                ctrl.copySensitive('$k=$v', label: k),
                          ),
                        ],
                      ),
                    );
                  }),
                ],
              ),
            ),
          ] else if (kind == 'ssh_key') ...[
            _FieldCard(
              label: '算法与公钥',
              value:
                  '${payload['algorithm'] ?? 'ed25519'}\n${payload['public_key'] ?? ''}',
              onCopy: () => ctrl.copySensitive(
                payload['public_key'] as String? ?? '',
                label: 'SSH 公钥',
              ),
            ),
            if ((payload['fingerprint'] as String?)?.trim().isNotEmpty == true) ...[
              const SizedBox(height: 10),
              _FieldCard(
                label: 'SSH 指纹 (SHA-256)',
                value: payload['fingerprint'] as String,
                onCopy: () => ctrl.copySensitive(
                  payload['fingerprint'] as String,
                  label: 'SSH 指纹',
                ),
              ),
            ],
            if ((payload['source_path'] as String?)?.trim().isNotEmpty == true) ...[
              const SizedBox(height: 10),
              _SectionCard(
                title: '本机密钥路径',
                child: SelectableText(payload['source_path'] as String),
              ),
            ],
            if ((payload['hosts'] as List? ?? const []).isNotEmpty) ...[
              const SizedBox(height: 10),
              _SectionCard(
                title: '关联 SSH 服务器账户',
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: (payload['hosts'] as List).map((rawHost) {
                    final h = rawHost as Map;
                    final alias = h['alias'] as String? ?? '';
                    final hostname = h['hostname'] as String? ?? alias;
                    final user = h['user'] as String?;
                    final port = (h['port'] as num?)?.toInt() ?? 22;
                    final userPart = (user != null && user.isNotEmpty) ? '$user@' : '';
                    final portPart = port != 22 ? ' -p $port' : '';
                    return Padding(
                      padding: const EdgeInsets.only(bottom: 6),
                      child: Row(
                        children: [
                          Expanded(
                            child: Column(
                              crossAxisAlignment: CrossAxisAlignment.start,
                              children: [
                                Text(
                                  alias,
                                  style: const TextStyle(fontWeight: FontWeight.w600),
                                ),
                                Text(
                                  '$userPart$hostname${port != 22 ? ":$port" : ""}',
                                  style: TextStyle(
                                    fontSize: 12,
                                    color: VeylTheme.mutedOf(context),
                                  ),
                                ),
                              ],
                            ),
                          ),
                          IconButton(
                            tooltip: '复制 ssh $alias',
                            icon: const Icon(Icons.copy, size: 17),
                            onPressed: () => ctrl.copySensitive(
                              'ssh $alias',
                              label: 'SSH 命令 ($alias)',
                            ),
                          ),
                          if (portPart.isNotEmpty || userPart.isNotEmpty)
                            IconButton(
                              tooltip: '复制直连命令',
                              icon: const Icon(Icons.terminal_outlined, size: 17),
                              onPressed: () => ctrl.copySensitive(
                                'ssh$portPart $userPart$hostname',
                                label: '直连命令',
                              ),
                            ),
                        ],
                      ),
                    );
                  }).toList(),
                ),
              ),
            ],
            const SizedBox(height: 10),
            _SecretFieldCard(
              label: 'SSH 私钥 (仅签名代理内存使用)',
              value: payload['private_key'] as String? ?? '',
              revealed: _revealedKeys.contains('ssh_$itemId'),
              onToggleReveal: () => _toggleReveal('ssh_$itemId'),
              onCopy: () => ctrl.copySensitive(
                payload['private_key'] as String? ?? '',
                label: 'SSH 私钥',
              ),
            ),
            if ((payload['notes'] as String?)?.trim().isNotEmpty == true) ...[
              const SizedBox(height: 10),
              _SectionCard(
                title: 'SSH 备注',
                child: SelectableText(payload['notes'] as String),
              ),
            ],
          ] else if (kind == 'secure_file' && payload['file'] is Map) ...[
            Builder(
              builder: (context) {
                final fileAtt = FileAttachmentInfo.fromJson(
                  Map<String, dynamic>.from(payload['file'] as Map),
                );
                final envStr = (payload['env'] as String?)?.trim();
                return Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: [
                    _SectionCard(
                      title: '加密文件详情（按需懒解密 · XChaCha20-Poly1305）',
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Text(
                            fileAtt.fileName,
                            style: const TextStyle(
                              fontSize: 15,
                              fontWeight: FontWeight.w700,
                            ),
                          ),
                          const SizedBox(height: 6),
                          Text(
                            '大小: ${fileAtt.formattedSize} · MIME: ${fileAtt.mimeType}${envStr != null && envStr.isNotEmpty ? ' · 环境: $envStr' : ''}',
                            style: TextStyle(fontSize: 12.5, color: muted),
                          ),
                          if (fileAtt.sha256Hex.isNotEmpty) ...[
                            const SizedBox(height: 4),
                            Text(
                              'SHA-256: ${fileAtt.sha256Hex.substring(0, fileAtt.sha256Hex.length.clamp(0, 24))}...',
                              style: TextStyle(
                                fontFamily: 'monospace',
                                fontSize: 11.5,
                                color: muted,
                              ),
                            ),
                          ],
                          const SizedBox(height: 12),
                          Wrap(
                            spacing: 8,
                            runSpacing: 8,
                            children: [
                              OutlinedButton.icon(
                                key: const Key('file_preview_btn'),
                                onPressed: () => showFilePreviewDialog(
                                  context,
                                  ctrl,
                                  fileAtt,
                                ),
                                icon: const Icon(
                                  Icons.visibility_outlined,
                                  size: 17,
                                ),
                                label: const Text('预览内容'),
                              ),
                              FilledButton.icon(
                                key: const Key('file_export_btn'),
                                onPressed: () => ctrl.exportFileBlob(fileAtt),
                                icon: const Icon(
                                  Icons.download_outlined,
                                  size: 17,
                                ),
                                label: const Text('导出保存'),
                              ),
                            ],
                          ),
                        ],
                      ),
                    ),
                    if (payload['notes'] != null &&
                        (payload['notes'] as String).isNotEmpty) ...[
                      const SizedBox(height: 10),
                      _SectionCard(
                        title: '备注',
                        child: SelectableText(payload['notes'] as String),
                      ),
                    ],
                  ],
                );
              },
            ),
          ] else ...[
            _SectionCard(
              title: '安全笔记内容',
              child: SelectableText(payload['markdown'] as String? ?? ''),
            ),
          ],
          const SizedBox(height: 12),
          AttachmentListCard(
            ctrl: ctrl,
            itemId: itemId,
            attachments: (payload['attachments'] as List? ?? const [])
                .map(
                  (a) => FileAttachmentInfo.fromJson(
                    Map<String, dynamic>.from(a as Map),
                  ),
                )
                .toList(),
            title: kind == 'secure_file' ? '附加文件' : '加密附件',
          ),
        ],
      ),
    );
  }
}

class _FieldCard extends StatelessWidget {
  const _FieldCard({
    required this.label,
    required this.value,
    required this.onCopy,
  });

  final String label;
  final String value;
  final VoidCallback onCopy;

  @override
  Widget build(BuildContext context) {
    final border = VeylTheme.borderOf(context);
    final muted = VeylTheme.mutedOf(context);
    return Container(
      padding: const EdgeInsets.all(14),
      decoration: BoxDecoration(
        color: VeylTheme.surfaceOf(context),
        borderRadius: BorderRadius.circular(12),
        border: Border.all(color: border),
      ),
      child: Row(
        children: [
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(label, style: TextStyle(fontSize: 11.5, color: muted)),
                const SizedBox(height: 4),
                SelectableText(
                  value,
                  style: const TextStyle(fontWeight: FontWeight.w500),
                ),
              ],
            ),
          ),
          IconButton(
            tooltip: '复制',
            onPressed: onCopy,
            icon: const Icon(Icons.copy, size: 18),
          ),
        ],
      ),
    );
  }
}

class _SecretFieldCard extends StatelessWidget {
  const _SecretFieldCard({
    required this.label,
    required this.value,
    required this.revealed,
    required this.onToggleReveal,
    required this.onCopy,
  });

  final String label;
  final String value;
  final bool revealed;
  final VoidCallback onToggleReveal;
  final VoidCallback onCopy;

  @override
  Widget build(BuildContext context) {
    final border = VeylTheme.borderOf(context);
    final muted = VeylTheme.mutedOf(context);
    return Container(
      padding: const EdgeInsets.all(14),
      decoration: BoxDecoration(
        color: VeylTheme.surfaceOf(context),
        borderRadius: BorderRadius.circular(12),
        border: Border.all(color: border),
      ),
      child: Row(
        children: [
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(label, style: TextStyle(fontSize: 11.5, color: muted)),
                const SizedBox(height: 4),
                SelectableText(
                  revealed ? value : '••••••••••••••••••••',
                  style: const TextStyle(
                    fontFamily: 'monospace',
                    fontSize: 13.5,
                  ),
                ),
              ],
            ),
          ),
          IconButton(
            tooltip: revealed ? '隐藏' : '显示',
            onPressed: onToggleReveal,
            icon: Icon(
              revealed
                  ? Icons.visibility_off_outlined
                  : Icons.visibility_outlined,
              size: 18,
            ),
          ),
          IconButton(
            tooltip: '复制（30 秒自毁）',
            onPressed: onCopy,
            icon: const Icon(Icons.copy, size: 18),
          ),
        ],
      ),
    );
  }
}

class _SectionCard extends StatelessWidget {
  const _SectionCard({required this.title, required this.child});
  final String title;
  final Widget child;

  @override
  Widget build(BuildContext context) {
    final border = VeylTheme.borderOf(context);
    final muted = VeylTheme.mutedOf(context);
    return Container(
      padding: const EdgeInsets.all(14),
      decoration: BoxDecoration(
        color: VeylTheme.surfaceOf(context),
        borderRadius: BorderRadius.circular(12),
        border: Border.all(color: border),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(title, style: TextStyle(fontSize: 11.5, color: muted)),
          const SizedBox(height: 8),
          child,
        ],
      ),
    );
  }
}

class _LiveTotpCard extends StatefulWidget {
  const _LiveTotpCard({
    required this.ctrl,
    required this.itemId,
    required this.title,
    required this.secretB32,
    this.digits = 6,
    this.period = 30,
    this.algorithm = 'SHA1',
  });
  final VaultController ctrl;
  final String itemId;
  final String title;
  final String secretB32;
  final int digits;
  final int period;
  final String algorithm;

  @override
  State<_LiveTotpCard> createState() => _LiveTotpCardState();
}

class _LiveTotpCardState extends State<_LiveTotpCard> {
  String _code = '------';
  int _remaining = 30;
  int _period = 30;
  Timer? _timer;

  @override
  void initState() {
    super.initState();
    _tick();
    _timer = Timer.periodic(const Duration(seconds: 1), (_) => _tick());
  }

  @override
  void didUpdateWidget(covariant _LiveTotpCard oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.secretB32 != widget.secretB32 ||
        oldWidget.algorithm != widget.algorithm) {
      _tick();
    }
  }

  Future<void> _tick() async {
    if (widget.secretB32.isEmpty) return;
    try {
      final res = await widget.ctrl.computeTotp(
        widget.secretB32,
        digits: widget.digits,
        period: widget.period,
        algorithm: widget.algorithm,
      );
      if (!mounted) return;
      setState(() {
        _code = res['code'] as String? ?? '------';
        _remaining = (res['remaining_sec'] as num?)?.toInt() ?? 30;
        _period = (res['period'] as num?)?.toInt() ?? 30;
      });
    } catch (_) {}
  }

  Future<void> _showQr() async {
    try {
      final uri = await widget.ctrl.buildOtpAuthUri(widget.itemId);
      if (!mounted) return;
      await showDialog<void>(
        context: context,
        builder: (ctx) => AlertDialog(
          title: Text('${widget.title} · 2FA 二维码'),
          content: SizedBox(
            width: 280,
            child: Column(
              mainAxisSize: MainAxisSize.min,
              children: [
                Container(
                  padding: const EdgeInsets.all(12),
                  decoration: BoxDecoration(
                    color: Colors.white,
                    borderRadius: BorderRadius.circular(12),
                  ),
                  child: QrImageView(
                    data: uri,
                    version: QrVersions.auto,
                    size: 200,
                    backgroundColor: Colors.white,
                  ),
                ),
                const SizedBox(height: 10),
                Text(
                  '可扫描此二维码将此 2FA 导出到其他验证器',
                  textAlign: TextAlign.center,
                  style: TextStyle(fontSize: 12, color: VeylTheme.mutedOf(ctx)),
                ),
              ],
            ),
          ),
          actions: [
            TextButton(
              onPressed: () =>
                  widget.ctrl.copySensitive(uri, label: 'otpauth 链接'),
              child: const Text('复制链接'),
            ),
            FilledButton(
              onPressed: () => Navigator.of(ctx).pop(),
              child: const Text('关闭'),
            ),
          ],
        ),
      );
    } catch (_) {}
  }

  @override
  void dispose() {
    _timer?.cancel();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final border = VeylTheme.borderOf(context);
    final muted = VeylTheme.mutedOf(context);
    final formatted = _code.length == 6
        ? '${_code.substring(0, 3)} ${_code.substring(3)}'
        : _code.length == 8
            ? '${_code.substring(0, 4)} ${_code.substring(4)}'
            : _code;

    return Container(
      padding: const EdgeInsets.all(14),
      decoration: BoxDecoration(
        color: VeylTheme.surfaceOf(context),
        borderRadius: BorderRadius.circular(12),
        border: Border.all(color: border),
      ),
      child: Row(
        children: [
          SizedBox(
            width: 32,
            height: 32,
            child: CircularProgressIndicator(
              value: _remaining / (_period > 0 ? _period : 30),
              strokeWidth: 3,
            ),
          ),
          const SizedBox(width: 14),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  '动态 TOTP 验证码 (${widget.algorithm} · 剩余 $_remaining 秒)',
                  style: TextStyle(fontSize: 11.5, color: muted),
                ),
                const SizedBox(height: 2),
                SelectableText(
                  formatted,
                  style: const TextStyle(
                    fontFamily: 'monospace',
                    fontSize: 22,
                    fontWeight: FontWeight.w700,
                    letterSpacing: 1.5,
                  ),
                ),
              ],
            ),
          ),
          IconButton(
            tooltip: '显示 2FA 二维码',
            onPressed: _showQr,
            icon: const Icon(Icons.qr_code_2_outlined, size: 19),
          ),
          IconButton(
            tooltip: '复制 TOTP',
            onPressed: () =>
                widget.ctrl.copySensitive(_code, label: 'TOTP 验证码'),
            icon: const Icon(Icons.copy, size: 18),
          ),
        ],
      ),
    );
  }
}
