<?php
// Sistema de idiomas de WakeLab. El código fuente está escrito en inglés —
// t('texto en inglés') devuelve ese mismo texto tal cual si el idioma activo
// es inglés, o la traducción si es español (buscándola en i18n_es.php por el
// texto en inglés como clave). Si falta una traducción, devuelve el inglés
// sin romper nada — nunca un string vacío ni un error.
//
// Un solo idioma global (settings.lang) — WakeLab tiene un único usuario
// admin, no hace falta por-usuario. Default: español.

function wlLang(): string {
	static $lang = null;
	if ($lang !== null) return $lang;
	global $pdo;
	try {
		$row = $pdo->query("SELECT `value` FROM settings WHERE `key`='lang' LIMIT 1")->fetchColumn();
		$lang = ($row === 'en') ? 'en' : 'es';
	} catch (Throwable) {
		$lang = 'es';
	}
	return $lang;
}

function wlDict(): array {
	static $dict = null;
	if ($dict === null) {
		$dict = file_exists(__DIR__ . '/i18n_es.php') ? require __DIR__ . '/i18n_es.php' : [];
	}
	return $dict;
}

function t(string $en): string {
	if (wlLang() === 'en') return $en;
	$dict = wlDict();
	return $dict[$en] ?? $en;
}
