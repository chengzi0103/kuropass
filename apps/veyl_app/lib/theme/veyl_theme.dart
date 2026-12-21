import 'package:flutter/material.dart';

class VeylColors {
  static const cobalt = Color(0xFF1D4ED8);
  static const cobaltLight = Color(0xFF3B82F6);
  static const cobaltSoft = Color(0xFFEFF4FF);

  static const lightCanvas = Color(0xFFF6F7F9);
  static const lightSurface = Color(0xFFFFFFFF);
  static const lightBorder = Color(0xFFE4E7EC);
  static const lightInk = Color(0xFF101828);
  static const lightMuted = Color(0xFF667085);

  static const darkCanvas = Color(0xFF0E1116);
  static const darkSurface = Color(0xFF161B22);
  static const darkBorder = Color(0xFF272E3B);
  static const darkInk = Color(0xFFF0F6FC);
  static const darkMuted = Color(0xFF8B949E);

  static const successFg = Color(0xFF067647);
  static const successBg = Color(0xFFECFDF3);
  static const warnFg = Color(0xFFB54708);
  static const warnBg = Color(0xFFFFFAEB);
  static const dangerFg = Color(0xFFB42318);
  static const dangerBg = Color(0xFFFEF3F2);
}

class VeylTheme {
  static ThemeData light() {
    final base = ThemeData(
      useMaterial3: true,
      brightness: Brightness.light,
      colorScheme: ColorScheme.fromSeed(
        seedColor: VeylColors.cobalt,
        brightness: Brightness.light,
        primary: VeylColors.cobalt,
        surface: VeylColors.lightSurface,
      ),
    );
    return base.copyWith(
      scaffoldBackgroundColor: VeylColors.lightCanvas,
      cardTheme: CardThemeData(
        color: VeylColors.lightSurface,
        elevation: 0,
        margin: EdgeInsets.zero,
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(12),
          side: const BorderSide(color: VeylColors.lightBorder),
        ),
      ),
      dividerColor: VeylColors.lightBorder,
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
          borderSide: const BorderSide(color: VeylColors.cobalt, width: 1.5),
        ),
      ),
    );
  }

  static ThemeData dark() {
    final base = ThemeData(
      useMaterial3: true,
      brightness: Brightness.dark,
      colorScheme: ColorScheme.fromSeed(
        seedColor: VeylColors.cobaltLight,
        brightness: Brightness.dark,
        primary: VeylColors.cobaltLight,
        surface: VeylColors.darkSurface,
      ),
    );
    return base.copyWith(
      scaffoldBackgroundColor: VeylColors.darkCanvas,
      cardTheme: CardThemeData(
        color: VeylColors.darkSurface,
        elevation: 0,
        margin: EdgeInsets.zero,
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(12),
          side: const BorderSide(color: VeylColors.darkBorder),
        ),
      ),
      dividerColor: VeylColors.darkBorder,
      inputDecorationTheme: InputDecorationTheme(
        filled: true,
        fillColor: VeylColors.darkSurface,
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
          borderSide: const BorderSide(color: VeylColors.cobaltLight, width: 1.5),
        ),
      ),
    );
  }

  static Color borderOf(BuildContext context) =>
      Theme.of(context).brightness == Brightness.dark
          ? VeylColors.darkBorder
          : VeylColors.lightBorder;

  static Color mutedOf(BuildContext context) =>
      Theme.of(context).brightness == Brightness.dark
          ? VeylColors.darkMuted
          : VeylColors.lightMuted;

  static Color surfaceOf(BuildContext context) =>
      Theme.of(context).brightness == Brightness.dark
          ? VeylColors.darkSurface
          : VeylColors.lightSurface;
}
