import 'package:flutter/material.dart';

class VeylColors {
  static const accent = Color(0xFF0F766E);
  static const accentDark = Color(0xFF5CD1B8);
  static const accentSoftLight = Color(0xFFEDF7F5);
  static const accentSoftDark = Color(0xFF132623);

  // Semantic aliases preserved for external callers (zero blue cast).
  static const cobalt = accent;
  static const cobaltLight = accentDark;
  static const cobaltSoft = accentSoftLight;

  static const lightCanvas = Color(0xFFF5F4F0);
  static const lightSurface = Color(0xFFFFFFFF);
  static const lightBorder = Color(0xFFE3E1DA);
  static const lightInk = Color(0xFF111214);
  static const lightMuted = Color(0xFF63646B);

  static const darkCanvas = Color(0xFF09090B);
  static const darkSurface = Color(0xFF151619);
  static const darkBorder = Color(0xFF26272C);
  static const darkInk = Color(0xFFF4F2EC);
  static const darkMuted = Color(0xFFA1A1AA);

  static const successFg = Color(0xFF157347);
  static const successFgDark = Color(0xFF6EE7B7);
  static const successBg = Color(0xFFECF7F0);
  static const successBgDark = Color(0xFF0F261A);

  static const warnFg = Color(0xFFA15C07);
  static const warnFgDark = Color(0xFFFCD34D);
  static const warnBg = Color(0xFFFDF6E9);
  static const warnBgDark = Color(0xFF2B1F0B);

  static const dangerFg = Color(0xFFB42318);
  static const dangerFgDark = Color(0xFFFCA5A5);
  static const dangerBg = Color(0xFFFEF2F2);
  static const dangerBgDark = Color(0xFF2B1214);
}

class VeylTheme {
  static ThemeData light() {
    const scheme = ColorScheme.light(
      primary: VeylColors.lightInk,
      onPrimary: Color(0xFFF4F2EC),
      primaryContainer: VeylColors.accentSoftLight,
      onPrimaryContainer: VeylColors.accent,
      secondary: VeylColors.accent,
      onSecondary: Colors.white,
      secondaryContainer: VeylColors.accentSoftLight,
      onSecondaryContainer: VeylColors.accent,
      surface: VeylColors.lightSurface,
      onSurface: VeylColors.lightInk,
      onSurfaceVariant: VeylColors.lightMuted,
      outline: VeylColors.lightBorder,
      outlineVariant: VeylColors.lightBorder,
      error: VeylColors.dangerFg,
      onError: Colors.white,
    );

    final base = ThemeData(
      useMaterial3: true,
      brightness: Brightness.light,
      colorScheme: scheme,
    );

    return base.copyWith(
      scaffoldBackgroundColor: VeylColors.lightCanvas,
      appBarTheme: const AppBarTheme(
        backgroundColor: VeylColors.lightSurface,
        foregroundColor: VeylColors.lightInk,
        surfaceTintColor: Colors.transparent,
        elevation: 0,
        scrolledUnderElevation: 0,
      ),
      cardTheme: CardThemeData(
        color: VeylColors.lightSurface,
        elevation: 0,
        margin: EdgeInsets.zero,
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(14),
          side: const BorderSide(color: VeylColors.lightBorder),
        ),
      ),
      dividerColor: VeylColors.lightBorder,
      dividerTheme: const DividerThemeData(
        color: VeylColors.lightBorder,
        thickness: 1,
      ),
      inputDecorationTheme: InputDecorationTheme(
        filled: true,
        fillColor: VeylColors.lightSurface,
        contentPadding: const EdgeInsets.symmetric(horizontal: 14, vertical: 12),
        border: OutlineInputBorder(
          borderRadius: BorderRadius.circular(10),
          borderSide: const BorderSide(color: VeylColors.lightBorder),
        ),
        enabledBorder: OutlineInputBorder(
          borderRadius: BorderRadius.circular(10),
          borderSide: const BorderSide(color: VeylColors.lightBorder),
        ),
        focusedBorder: OutlineInputBorder(
          borderRadius: BorderRadius.circular(10),
          borderSide: const BorderSide(color: VeylColors.accent, width: 1.5),
        ),
      ),
      filledButtonTheme: FilledButtonThemeData(
        style: FilledButton.styleFrom(
          elevation: 0,
          shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(10)),
          padding: const EdgeInsets.symmetric(horizontal: 18, vertical: 13),
          textStyle: const TextStyle(fontWeight: FontWeight.w600, fontSize: 14),
        ),
      ),
      outlinedButtonTheme: OutlinedButtonThemeData(
        style: OutlinedButton.styleFrom(
          foregroundColor: VeylColors.lightInk,
          side: const BorderSide(color: VeylColors.lightBorder),
          shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(10)),
          padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 12),
        ),
      ),
      textButtonTheme: TextButtonThemeData(
        style: TextButton.styleFrom(
          foregroundColor: VeylColors.accent,
          textStyle: const TextStyle(fontWeight: FontWeight.w600),
        ),
      ),
      segmentedButtonTheme: SegmentedButtonThemeData(
        style: SegmentedButton.styleFrom(
          selectedBackgroundColor: VeylColors.lightInk,
          selectedForegroundColor: const Color(0xFFF4F2EC),
          backgroundColor: VeylColors.lightCanvas,
          foregroundColor: VeylColors.lightMuted,
          side: const BorderSide(color: VeylColors.lightBorder),
          shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(10)),
        ),
      ),
      navigationRailTheme: NavigationRailThemeData(
        backgroundColor: VeylColors.lightSurface,
        indicatorColor: VeylColors.accentSoftLight,
        selectedIconTheme: const IconThemeData(color: VeylColors.accent),
        unselectedIconTheme: const IconThemeData(color: VeylColors.lightMuted),
        selectedLabelTextStyle: const TextStyle(
          color: VeylColors.lightInk,
          fontWeight: FontWeight.w600,
          fontSize: 12,
        ),
        unselectedLabelTextStyle: const TextStyle(
          color: VeylColors.lightMuted,
          fontSize: 12,
        ),
      ),
      navigationBarTheme: NavigationBarThemeData(
        backgroundColor: VeylColors.lightSurface,
        surfaceTintColor: Colors.transparent,
        indicatorColor: VeylColors.accentSoftLight,
        iconTheme: WidgetStateProperty.resolveWith((states) {
          final selected = states.contains(WidgetState.selected);
          return IconThemeData(
            color: selected ? VeylColors.accent : VeylColors.lightMuted,
          );
        }),
      ),
      dialogTheme: DialogThemeData(
        backgroundColor: VeylColors.lightSurface,
        surfaceTintColor: Colors.transparent,
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(16),
          side: const BorderSide(color: VeylColors.lightBorder),
        ),
      ),
      bottomSheetTheme: const BottomSheetThemeData(
        backgroundColor: VeylColors.lightSurface,
        surfaceTintColor: Colors.transparent,
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.vertical(top: Radius.circular(18)),
        ),
      ),
      chipTheme: ChipThemeData(
        backgroundColor: VeylColors.lightCanvas,
        side: const BorderSide(color: VeylColors.lightBorder),
        shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(8)),
      ),
    );
  }

  static ThemeData dark() {
    const scheme = ColorScheme.dark(
      primary: VeylColors.darkInk,
      onPrimary: VeylColors.darkCanvas,
      primaryContainer: VeylColors.accentSoftDark,
      onPrimaryContainer: VeylColors.accentDark,
      secondary: VeylColors.accentDark,
      onSecondary: VeylColors.darkCanvas,
      secondaryContainer: VeylColors.accentSoftDark,
      onSecondaryContainer: VeylColors.accentDark,
      surface: VeylColors.darkSurface,
      onSurface: VeylColors.darkInk,
      onSurfaceVariant: VeylColors.darkMuted,
      outline: VeylColors.darkBorder,
      outlineVariant: VeylColors.darkBorder,
      error: Color(0xFFE5534B),
      onError: VeylColors.darkCanvas,
    );

    final base = ThemeData(
      useMaterial3: true,
      brightness: Brightness.dark,
      colorScheme: scheme,
    );

    return base.copyWith(
      scaffoldBackgroundColor: VeylColors.darkCanvas,
      appBarTheme: const AppBarTheme(
        backgroundColor: VeylColors.darkSurface,
        foregroundColor: VeylColors.darkInk,
        surfaceTintColor: Colors.transparent,
        elevation: 0,
        scrolledUnderElevation: 0,
      ),
      cardTheme: CardThemeData(
        color: VeylColors.darkSurface,
        elevation: 0,
        margin: EdgeInsets.zero,
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(14),
          side: const BorderSide(color: VeylColors.darkBorder),
        ),
      ),
      dividerColor: VeylColors.darkBorder,
      dividerTheme: const DividerThemeData(
        color: VeylColors.darkBorder,
        thickness: 1,
      ),
      inputDecorationTheme: InputDecorationTheme(
        filled: true,
        fillColor: VeylColors.darkCanvas,
        contentPadding: const EdgeInsets.symmetric(horizontal: 14, vertical: 12),
        border: OutlineInputBorder(
          borderRadius: BorderRadius.circular(10),
          borderSide: const BorderSide(color: VeylColors.darkBorder),
        ),
        enabledBorder: OutlineInputBorder(
          borderRadius: BorderRadius.circular(10),
          borderSide: const BorderSide(color: VeylColors.darkBorder),
        ),
        focusedBorder: OutlineInputBorder(
          borderRadius: BorderRadius.circular(10),
          borderSide: const BorderSide(color: VeylColors.accentDark, width: 1.5),
        ),
      ),
      filledButtonTheme: FilledButtonThemeData(
        style: FilledButton.styleFrom(
          elevation: 0,
          shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(10)),
          padding: const EdgeInsets.symmetric(horizontal: 18, vertical: 13),
          textStyle: const TextStyle(fontWeight: FontWeight.w600, fontSize: 14),
        ),
      ),
      outlinedButtonTheme: OutlinedButtonThemeData(
        style: OutlinedButton.styleFrom(
          foregroundColor: VeylColors.darkInk,
          side: const BorderSide(color: VeylColors.darkBorder),
          shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(10)),
          padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 12),
        ),
      ),
      textButtonTheme: TextButtonThemeData(
        style: TextButton.styleFrom(
          foregroundColor: VeylColors.accentDark,
          textStyle: const TextStyle(fontWeight: FontWeight.w600),
        ),
      ),
      segmentedButtonTheme: SegmentedButtonThemeData(
        style: SegmentedButton.styleFrom(
          selectedBackgroundColor: VeylColors.darkInk,
          selectedForegroundColor: VeylColors.darkCanvas,
          backgroundColor: VeylColors.darkCanvas,
          foregroundColor: VeylColors.darkMuted,
          side: const BorderSide(color: VeylColors.darkBorder),
          shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(10)),
        ),
      ),
      navigationRailTheme: NavigationRailThemeData(
        backgroundColor: VeylColors.darkSurface,
        indicatorColor: VeylColors.accentSoftDark,
        selectedIconTheme: const IconThemeData(color: VeylColors.accentDark),
        unselectedIconTheme: const IconThemeData(color: VeylColors.darkMuted),
        selectedLabelTextStyle: const TextStyle(
          color: VeylColors.darkInk,
          fontWeight: FontWeight.w600,
          fontSize: 12,
        ),
        unselectedLabelTextStyle: const TextStyle(
          color: VeylColors.darkMuted,
          fontSize: 12,
        ),
      ),
      navigationBarTheme: NavigationBarThemeData(
        backgroundColor: VeylColors.darkSurface,
        surfaceTintColor: Colors.transparent,
        indicatorColor: VeylColors.accentSoftDark,
        iconTheme: WidgetStateProperty.resolveWith((states) {
          final selected = states.contains(WidgetState.selected);
          return IconThemeData(
            color: selected ? VeylColors.accentDark : VeylColors.darkMuted,
          );
        }),
      ),
      dialogTheme: DialogThemeData(
        backgroundColor: VeylColors.darkSurface,
        surfaceTintColor: Colors.transparent,
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(16),
          side: const BorderSide(color: VeylColors.darkBorder),
        ),
      ),
      bottomSheetTheme: const BottomSheetThemeData(
        backgroundColor: VeylColors.darkSurface,
        surfaceTintColor: Colors.transparent,
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.vertical(top: Radius.circular(18)),
        ),
      ),
      chipTheme: ChipThemeData(
        backgroundColor: VeylColors.darkCanvas,
        side: const BorderSide(color: VeylColors.darkBorder),
        shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(8)),
      ),
    );
  }

  static bool isDark(BuildContext context) =>
      Theme.of(context).brightness == Brightness.dark;

  static Color borderOf(BuildContext context) =>
      isDark(context) ? VeylColors.darkBorder : VeylColors.lightBorder;

  static Color mutedOf(BuildContext context) =>
      isDark(context) ? VeylColors.darkMuted : VeylColors.lightMuted;

  static Color surfaceOf(BuildContext context) =>
      isDark(context) ? VeylColors.darkSurface : VeylColors.lightSurface;

  static Color accentOf(BuildContext context) =>
      isDark(context) ? VeylColors.accentDark : VeylColors.accent;

  static Color accentSoftOf(BuildContext context) =>
      isDark(context) ? VeylColors.accentSoftDark : VeylColors.accentSoftLight;

  static Color successFgOf(BuildContext context) =>
      isDark(context) ? VeylColors.successFgDark : VeylColors.successFg;

  static Color successBgOf(BuildContext context) =>
      isDark(context) ? VeylColors.successBgDark : VeylColors.successBg;

  static Color warnFgOf(BuildContext context) =>
      isDark(context) ? VeylColors.warnFgDark : VeylColors.warnFg;

  static Color warnBgOf(BuildContext context) =>
      isDark(context) ? VeylColors.warnBgDark : VeylColors.warnBg;

  static Color dangerFgOf(BuildContext context) =>
      isDark(context) ? VeylColors.dangerFgDark : VeylColors.dangerFg;

  static Color dangerBgOf(BuildContext context) =>
      isDark(context) ? VeylColors.dangerBgDark : VeylColors.dangerBg;
}
