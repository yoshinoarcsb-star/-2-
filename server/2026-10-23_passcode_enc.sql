-- 管理画面で合言葉を確認できるようにするための変更(2026-10-23)
-- Supabaseダッシュボードの SQL Editor に貼り付けて、1回だけ実行してください。
-- そのあと Edge Function の Secrets に PASSCODE_KEY(32文字以上のランダムな文字列)を追加し、
-- 新しい swift-worker.ts をデプロイしてください。

-- 1) 合言葉を暗号化して入れておく列を追加します。
--    ログインの照合は今まで通りハッシュで行い、この列は管理画面での表示にだけ使います。
--    暗号の鍵はDBではなく Edge Function の Secrets(PASSCODE_KEY)にだけ置くため、
--    DBの中身だけが漏れても合言葉は読めません。
alter table public.students add column if not exists passcode_enc text;

-- 2) 生徒表を公開キーから直接読めないようにします(Edge Functionはサービスキーで読むため影響しません)。
alter table public.students enable row level security;
revoke all on table public.students from anon, authenticated;

-- メモ: これより前に登録した生徒は暗号化した合言葉がないため、管理画面では「未保存」と表示されます。
-- その生徒は管理画面の「再発行」か「編集」で合言葉を設定し直すと表示されるようになります。
