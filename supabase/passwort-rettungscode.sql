-- Passwort zurücksetzen mit Rettungscode (Turbo Ring)
-- Legt eine private Tabelle mit gehashten Rettungscodes und drei Funktionen an.
create schema if not exists private;
revoke all on schema private from public, anon, authenticated;

create table if not exists private.recovery (
  uid uuid primary key references auth.users(id) on delete cascade,
  code_hash text not null,
  created_at timestamptz not null default now(),
  fails int not null default 0,
  locked_until timestamptz
);
revoke all on private.recovery from public, anon, authenticated;

-- angemeldeter Spieler speichert (oder ersetzt) seinen Rettungscode; gespeichert wird nur ein bcrypt-Hash
create or replace function public.set_recovery_code(p_code text)
returns void language plpgsql security definer set search_path = '' as $$
declare u uuid := auth.uid();
begin
  if u is null then raise exception 'nicht angemeldet'; end if;
  if p_code is null or length(p_code) < 12 then raise exception 'code zu kurz'; end if;
  insert into private.recovery(uid, code_hash) values (u, extensions.crypt(upper(p_code), extensions.gen_salt('bf', 8)))
  on conflict (uid) do update set code_hash = excluded.code_hash, created_at = now(), fails = 0, locked_until = null;
end $$;

create or replace function public.has_recovery_code()
returns boolean language sql stable security definer set search_path = '' as $$
  select exists(select 1 from private.recovery where uid = auth.uid());
$$;

-- Name + Rettungscode setzen ein neues Passwort; 5 Fehlversuche sperren den Code für 15 Minuten
create or replace function public.reset_password_with_code(p_name text, p_code text, p_new text)
returns text language plpgsql security definer set search_path = '' as $$
declare u uuid; r private.recovery%rowtype;
begin
  if p_new is null or length(p_new) < 6 then return 'weak'; end if;
  select id into u from auth.users where email = lower(coalesce(p_name,'')) || '@spieler.turbo-ring.github.io';
  if u is null then return 'wrong'; end if;
  select * into r from private.recovery where uid = u for update;
  if not found then return 'nocode'; end if;
  if r.locked_until is not null and r.locked_until > now() then return 'locked'; end if;
  if r.code_hash <> extensions.crypt(upper(regexp_replace(coalesce(p_code,''), '[^A-Za-z0-9]', '', 'g')), r.code_hash) then
    update private.recovery set fails = fails + 1,
      locked_until = case when fails + 1 >= 5 then now() + interval '15 minutes' else null end
      where uid = u;
    return 'wrong';
  end if;
  update auth.users set encrypted_password = extensions.crypt(p_new, extensions.gen_salt('bf', 10)), updated_at = now() where id = u;
  -- alte Anmeldungen auf anderen Geräten beenden
  delete from auth.refresh_tokens where user_id = u::text;
  delete from auth.sessions where user_id = u;
  update private.recovery set fails = 0, locked_until = null where uid = u;
  return 'ok';
end $$;

revoke all on function public.set_recovery_code(text) from public, anon;
revoke all on function public.has_recovery_code() from public, anon;
revoke all on function public.reset_password_with_code(text,text,text) from public;
grant execute on function public.set_recovery_code(text) to authenticated;
grant execute on function public.has_recovery_code() to authenticated;
grant execute on function public.reset_password_with_code(text,text,text) to anon, authenticated;
