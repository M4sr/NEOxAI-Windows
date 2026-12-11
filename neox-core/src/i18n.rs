//! String UI empat bahasa (ID/EN/AR/JA) dan deteksi bahasa perangkat.
//!
//! Mengikuti Android: bahasa terdeteksi otomatis dari perangkat
//! (id/en/ar/ja, selain itu Indonesia); pilihan manual di menu
//! Pengaturan menimpanya. Kunci yang hilang jatuh ke Bahasa
//! Indonesia, lalu ke nama kuncinya sendiri agar terlihat saat uji.

/// Bahasa UI yang didukung.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lang {
    Id,
    En,
    Ar,
    Ja,
}

impl Lang {
    /// Kode bahasa ("id", "en", "ar", "ja").
    pub fn code(&self) -> &'static str {
        match self {
            Lang::Id => "id",
            Lang::En => "en",
            Lang::Ar => "ar",
            Lang::Ja => "ja",
        }
    }

    /// Bahasa dari kode; selain empat yang didukung → Indonesia.
    pub fn from_code(code: &str) -> Lang {
        match code.trim().to_lowercase().as_str() {
            "en" => Lang::En,
            "ar" => Lang::Ar,
            "ja" => Lang::Ja,
            _ => Lang::Id,
        }
    }

    /// True untuk bahasa kanan-ke-kiri (Arab).
    pub fn is_rtl(&self) -> bool {
        matches!(self, Lang::Ar)
    }
}

/// Deteksi bahasa dari nilai locale (mis. "id_ID.UTF-8", "en-US",
/// "ar_EG", "ja_JP"): ambil awalan sebelum `_`/`-`/`.`; selain
/// en/ar/ja jatuh ke Indonesia.
pub fn detect_lang_from(locale: Option<&str>) -> Lang {
    let raw = match locale {
        Some(v) if !v.trim().is_empty() => v.trim().to_lowercase(),
        _ => return Lang::Id,
    };
    let prefix: String = raw.chars().take_while(|c| c.is_ascii_alphabetic()).collect();
    Lang::from_code(&prefix)
}

/// Deteksi bahasa dari lingkungan proses (LC_ALL, lalu LANG).
pub fn detect_lang() -> Lang {
    let locale = std::env::var("LC_ALL")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .or_else(|| std::env::var("LANG").ok());
    detect_lang_from(locale.as_deref())
}

/// Ambil string UI untuk kunci pada bahasa tertentu.
pub fn t(lang: Lang, key: &str) -> &'static str {
    match STRINGS.iter().find(|(k, _)| *k == key) {
        Some((_, texts)) => {
            let idx = match lang {
                Lang::Id => 0,
                Lang::En => 1,
                Lang::Ar => 2,
                Lang::Ja => 3,
            };
            let text = texts[idx];
            if text.is_empty() {
                texts[0]
            } else {
                text
            }
        }
        None => leak_key(key),
    }
}

fn leak_key(key: &str) -> &'static str {
    // Kunci hilang ditampilkan apa adanya agar ketahuan saat uji;
    // bocoran kecil per kunci asing dapat diterima untuk jalur ini.
    Box::leak(key.to_string().into_boxed_str())
}

/// Semua kunci yang tersedia.
pub fn keys() -> Vec<&'static str> {
    STRINGS.iter().map(|(k, _)| *k).collect()
}

/// Tabel string: kunci → [Indonesia, Inggris, Arab, Jepang].
static STRINGS: &[(&str, [&str; 4])] = &[
    ("app_name", ["NEO x AI", "NEO x AI", "NEO x AI", "NEO x AI"]),
    ("tab_home", ["Beranda", "Home", "الرئيسية", "ホーム"]),
    ("tab_groups", ["Grup AI", "AI Groups", "مجموعات الذكاء", "AIグループ"]),
    ("tab_chat", ["Chat AI", "AI Chat", "محادثة الذكاء", "AIチャット"]),
    ("tab_cookies", ["Cookies", "Cookies", "ملفات الارتباط", "Cookie"]),
    ("tab_me", ["Saya", "Me", "حسابي", "マイ"]),
    ("hero_accounts", ["Akun", "Accounts", "الحسابات", "アカウント"]),
    ("hero_sessions_ready", ["Sesi siap", "Sessions ready", "جلسات جاهزة", "セッション準備完了"]),
    ("hero_favorites", ["Favorit", "Favorites", "المفضلة", "お気に入り"]),
    ("hero_ram", ["RAM perangkat", "Device RAM", "ذاكرة الجهاز", "デバイスRAM"]),
    ("quick_add_account", ["Tambah akun", "Add account", "إضافة حساب", "アカウント追加"]),
    ("quick_new_group", ["Grup baru", "New group", "مجموعة جديدة", "新規グループ"]),
    ("quick_new_chat", ["Chat baru", "New chat", "محادثة جديدة", "新規チャット"]),
    ("quick_guide", ["Panduan", "Guide", "الدليل", "ガイド"]),
    ("btn_open", ["Buka", "Open", "فتح", "開く"]),
    ("btn_save", ["Simpan", "Save", "حفظ", "保存"]),
    ("btn_cancel", ["Batal", "Cancel", "إلغاء", "キャンセル"]),
    ("btn_delete", ["Hapus", "Delete", "حذف", "削除"]),
    ("btn_send", ["Kirim", "Send", "إرسال", "送信"]),
    ("btn_attach", ["Lampirkan", "Attach", "إرفاق", "添付"]),
    ("btn_login", ["Masuk", "Sign in", "تسجيل الدخول", "ログイン"]),
    ("btn_connect_api", ["Hubungkan API", "Connect API", "ربط API", "API接続"]),
    ("btn_test_connection", ["Uji Koneksi", "Test Connection", "اختبار الاتصال", "接続テスト"]),
    ("btn_fetch_models", ["Ambil daftar model", "Fetch model list", "جلب قائمة النماذج", "モデル一覧を取得"]),
    ("btn_get_api_key", ["Ambil Kunci API", "Get API Key", "الحصول على مفتاح API", "APIキーを取得"]),
    ("btn_back", ["Kembali", "Back", "رجوع", "戻る"]),
    ("btn_close", ["Tutup", "Close", "إغلاق", "閉じる"]),
    ("btn_copy", ["Salin", "Copy", "نسخ", "コピー"]),
    ("btn_retry", ["Coba lagi", "Retry", "إعادة المحاولة", "再試行"]),
    ("chat_placeholder", ["Tulis pesan…", "Write a message…", "اكتب رسالة…", "メッセージを入力…"]),
    ("chat_thinking", ["AI sedang menjawab…", "AI is responding…", "الذكاء يرد…", "AIが回答中…"]),
    ("chat_copy", ["Salin", "Copy", "نسخ", "コピー"]),
    ("chat_retry", ["Jawab ulang", "Regenerate", "إعادة الإجابة", "再生成"]),
    ("chat_attach_doc", ["Lampirkan dokumen", "Attach document", "إرفاق مستند", "ドキュメントを添付"]),
    ("chat_new_messages", ["pesan baru", "new messages", "رسائل جديدة", "件の新着メッセージ"]),
    ("account_name", ["Nama akun", "Account name", "اسم الحساب", "アカウント名"]),
    ("account_service", ["Layanan", "Service", "الخدمة", "サービス"]),
    ("account_model", ["Model", "Model", "النموذج", "モデル"]),
    ("account_quota", ["Kuota tersisa", "Quota remaining", "الحصة المتبقية", "残りクォータ"]),
    ("account_tokens_today", ["Token hari ini", "Tokens today", "رموز اليوم", "本日のトークン"]),
    ("account_status_ready", ["Siap", "Ready", "جاهز", "準備完了"]),
    ("account_status_error", ["Bermasalah", "Problem", "مشكلة", "問題あり"]),
    ("account_save_key", ["Simpan kunci API di perangkat ini", "Save API key on this device", "حفظ مفتاح API على هذا الجهاز", "このデバイスにAPIキーを保存"]),
    ("settings_title", ["Pengaturan", "Settings", "الإعدادات", "設定"]),
    ("settings_language", ["Bahasa", "Language", "اللغة", "言語"]),
    ("settings_theme", ["Tema", "Theme", "المظهر", "テーマ"]),
    ("settings_backup", ["Cadangkan data", "Back up data", "نسخ احتياطي", "バックアップ"]),
    ("settings_restore", ["Pulihkan data", "Restore data", "استعادة البيانات", "復元"]),
    ("settings_about", ["Tentang", "About", "حول", "情報"]),
    ("settings_connection", ["Koneksi", "Connection", "الاتصال", "接続"]),
    ("quota_remaining", ["tersisa", "remaining", "متبقي", "残り"]),
    ("quota_reset", ["Reset", "Resets", "إعادة تعيين", "リセット"]),
    ("quota_no_data", ["Belum ada data", "No data yet", "لا توجد بيانات بعد", "データなし"]),
    ("error_network", ["Tidak bisa menjangkau server. Periksa koneksi internet kamu.", "Cannot reach the server. Check your internet connection.", "تعذر الوصول إلى الخادم. تحقق من اتصالك بالإنترنت.", "サーバーに接続できません。インターネット接続を確認してください。"]),
    ("error_wrong_key", ["Kunci API ditolak server. Periksa kunci API kamu.", "The server rejected the API key. Check your API key.", "رفض الخادم مفتاح API. تحقق من مفتاحك.", "サーバーがAPIキーを拒否しました。APIキーを確認してください。"]),
    ("error_rate_limit", ["Batas pemakaian tercapai. Tunggu sebentar lalu coba lagi.", "Rate limit reached. Wait a moment and try again.", "تم بلوغ حد الاستخدام. انتظر قليلًا وحاول مجددًا.", "利用上限に達しました。少し待って再試行してください。"]),
    ("error_model_not_found", ["Model tidak ditemukan di server.", "Model not found on the server.", "النموذج غير موجود على الخادم.", "サーバーにモデルが見つかりません。"]),
    ("search_placeholder", ["Cari…", "Search…", "بحث…", "検索…"]),
    ("empty_accounts", ["Belum ada akun. Tambahkan akun pertamamu.", "No accounts yet. Add your first account.", "لا توجد حسابات بعد. أضف حسابك الأول.", "アカウントがまだありません。最初のアカウントを追加してください。"]),
    ("empty_chats", ["Belum ada percakapan.", "No conversations yet.", "لا توجد محادثات بعد.", "会話がまだありません。"]),
    ("guide_title", ["Panduan", "Guide", "الدليل", "ガイド"]),
    ("guide_next", ["Berikutnya", "Next", "التالي", "次へ"]),
    ("guide_skip", ["Lewati", "Skip", "تخطي", "スキップ"]),
    ("guide_done", ["Selesai", "Done", "تم", "完了"]),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn minimal_40_kunci_dan_semua_bahasa_terisi() {
        assert!(STRINGS.len() >= 40, "kunci: {}", STRINGS.len());
        for (key, texts) in STRINGS {
            for (i, text) in texts.iter().enumerate() {
                assert!(!text.is_empty(), "kunci {key} bahasa {i} kosong");
            }
        }
        let mut ks = keys();
        ks.sort();
        ks.dedup();
        assert_eq!(ks.len(), STRINGS.len(), "kunci duplikat");
    }

    #[test]
    fn ambil_string_per_bahasa() {
        assert_eq!(t(Lang::Id, "tab_home"), "Beranda");
        assert_eq!(t(Lang::En, "tab_home"), "Home");
        assert_eq!(t(Lang::Ar, "btn_send"), "إرسال");
        assert_eq!(t(Lang::Ja, "btn_send"), "送信");
        assert_eq!(t(Lang::Id, "kunci-tidak-ada"), "kunci-tidak-ada");
    }

    #[test]
    fn deteksi_bahasa_dari_locale() {
        assert_eq!(detect_lang_from(Some("id_ID.UTF-8")), Lang::Id);
        assert_eq!(detect_lang_from(Some("en-US")), Lang::En);
        assert_eq!(detect_lang_from(Some("ar_EG.UTF-8")), Lang::Ar);
        assert_eq!(detect_lang_from(Some("ja_JP")), Lang::Ja);
        assert_eq!(detect_lang_from(Some("fr_FR")), Lang::Id);
        assert_eq!(detect_lang_from(Some("C")), Lang::Id);
        assert_eq!(detect_lang_from(None), Lang::Id);
        assert_eq!(detect_lang_from(Some("")), Lang::Id);
    }

    #[test]
    fn kode_dan_rtl() {
        assert_eq!(Lang::Ar.code(), "ar");
        assert!(Lang::Ar.is_rtl());
        assert!(!Lang::Ja.is_rtl());
        assert_eq!(Lang::from_code("EN"), Lang::En);
        assert_eq!(Lang::from_code("xx"), Lang::Id);
    }
}
