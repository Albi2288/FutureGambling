-- Future Gambling – sichere Supabase-Grunddatenbank
-- Ziel: Benutzerkonten, Profile, virtuelle (nicht auszahlbare) Community-Coins,
-- Chat, Direktnachrichten, Favoriten und Geräte-Registrierungsmetadaten.
--
-- WICHTIG:
-- 1) Dieses Skript im SQL Editor des NEUEN Projekts ausführen.
-- 2) Es ist ein sinnvoller NEUANFANG, KEIN vollständiger Klon des alten Backends.
-- 3) Die HTML-Datei ruft zusätzlich viele weitere RPC-Funktionen auf. Diese sind
--    hier absichtlich nicht als funktionslose Platzhalter angelegt.
-- 4) Passwörter werden ausschließlich von Supabase Auth verwaltet. Niemals
--    Klartext-Passwörter in einer eigenen Tabelle speichern.
-- 5) Coins sind rein virtuelle Punkte ohne Echtgeld-Einzahlung/-Auszahlung.

begin;

create extension if not exists pgcrypto with schema extensions;

-- ------------------------------------------------------------
-- PROFILE
-- ------------------------------------------------------------
create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  username text not null,
  bio text not null default '' check (char_length(bio) <= 80),
  avatar text not null default '🙂',
  color text not null default '#ffffff',
  title text not null default '',
  role text not null default 'user' check (role in ('user','vip','mod','admin')),
  balance bigint not null default 1000 check (balance >= 0),
  favorites text[] not null default '{}',
  is_hidden_test boolean not null default false,
  last_game text not null default 'lobby',
  last_seen timestamptz not null default now(),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create unique index if not exists profiles_username_lower_uq
  on public.profiles (lower(username));
create index if not exists profiles_balance_idx on public.profiles(balance desc);

create or replace function public.touch_updated_at()
returns trigger language plpgsql set search_path = public
as $$ begin new.updated_at := now(); return new; end; $$;

drop trigger if exists profiles_touch_updated_at on public.profiles;
create trigger profiles_touch_updated_at before update on public.profiles
for each row execute function public.touch_updated_at();

-- Erstellt nach einer Supabase-Auth-Registrierung automatisch ein Profil.
create or replace function public.handle_new_user()
returns trigger language plpgsql security definer set search_path = public
as $$
declare v_username text;
begin
  v_username := coalesce(nullif(trim(new.raw_user_meta_data->>'username'), ''), 'User_' || substr(new.id::text,1,8));
  if char_length(v_username) < 3 then
    v_username := 'User_' || substr(new.id::text,1,8);
  end if;
  insert into public.profiles(id, username)
  values (new.id, left(v_username,25))
  on conflict (id) do nothing;
  return new;
end;
$$;

drop trigger if exists on_auth_user_created_profile on auth.users;
create trigger on_auth_user_created_profile
after insert on auth.users for each row execute function public.handle_new_user();

-- ------------------------------------------------------------
-- VIRTUELLE COIN-TRANSAKTIONEN (keine Einsätze/keine Auszahlungen)
-- ------------------------------------------------------------
create table if not exists public.wallet_ledger (
  id bigint generated always as identity primary key,
  user_id uuid not null references public.profiles(id) on delete cascade,
  amount bigint not null check (amount <> 0),
  reason text not null,
  related_user_id uuid references public.profiles(id) on delete set null,
  created_at timestamptz not null default now()
);
create index if not exists wallet_ledger_user_created_idx
  on public.wallet_ledger(user_id, created_at desc);

-- ------------------------------------------------------------
-- CHAT / DIREKTNACHRICHTEN
-- ------------------------------------------------------------
create table if not exists public.chat_messages (
  id bigint generated always as identity primary key,
  user_id uuid not null references public.profiles(id) on delete cascade,
  channel text not null default 'global' check (channel in ('global','admin')),
  message text not null check (char_length(trim(message)) between 1 and 2000),
  created_at timestamptz not null default now()
);
create index if not exists chat_messages_channel_created_idx
  on public.chat_messages(channel, created_at desc);

create table if not exists public.direct_messages (
  id bigint generated always as identity primary key,
  sender_id uuid not null references public.profiles(id) on delete cascade,
  recipient_id uuid not null references public.profiles(id) on delete cascade,
  message text not null check (char_length(trim(message)) between 1 and 2000),
  created_at timestamptz not null default now(),
  read_at timestamptz,
  check (sender_id <> recipient_id)
);
create index if not exists direct_messages_pair_created_idx
  on public.direct_messages(sender_id, recipient_id, created_at);

-- ------------------------------------------------------------
-- FAVORITEN / GERÄTE / ANKÜNDIGUNGEN
-- ------------------------------------------------------------
create table if not exists public.user_favorites (
  user_id uuid not null references public.profiles(id) on delete cascade,
  favorite_user_id uuid not null references public.profiles(id) on delete cascade,
  created_at timestamptz not null default now(),
  primary key(user_id, favorite_user_id),
  check (user_id <> favorite_user_id)
);

create table if not exists public.device_registrations (
  id bigint generated always as identity primary key,
  user_id uuid not null references public.profiles(id) on delete cascade,
  device_id_hash text not null,
  first_seen timestamptz not null default now(),
  last_seen timestamptz not null default now(),
  unique(user_id, device_id_hash)
);

create table if not exists public.announcements (
  id bigint generated always as identity primary key,
  message text not null default '',
  active boolean not null default true,
  updated_by uuid references public.profiles(id) on delete set null,
  updated_at timestamptz not null default now()
);

-- ------------------------------------------------------------
-- RLS
-- ------------------------------------------------------------
alter table public.profiles enable row level security;
alter table public.wallet_ledger enable row level security;
alter table public.chat_messages enable row level security;
alter table public.direct_messages enable row level security;
alter table public.user_favorites enable row level security;
alter table public.device_registrations enable row level security;
alter table public.announcements enable row level security;

drop policy if exists "profiles readable by authenticated" on public.profiles;
create policy "profiles readable by authenticated" on public.profiles
for select to authenticated using (true);
drop policy if exists "profile owner can update own safe fields" on public.profiles;
create policy "profile owner can update own safe fields" on public.profiles
for update to authenticated using (id = auth.uid())
with check (id = auth.uid());

-- Ledger, Geräte und Direktnachrichten werden ausschließlich über RPC-Funktionen
-- verändert; direkte Client-Schreibrechte gibt es nicht.
drop policy if exists "users read own ledger" on public.wallet_ledger;
create policy "users read own ledger" on public.wallet_ledger
for select to authenticated using (user_id = auth.uid());

drop policy if exists "authenticated read chat" on public.chat_messages;
create policy "authenticated read chat" on public.chat_messages
for select to authenticated using (channel = 'global' or exists (
  select 1 from public.profiles p where p.id = auth.uid() and p.role in ('admin','mod')
));

drop policy if exists "users read own direct messages" on public.direct_messages;
create policy "users read own direct messages" on public.direct_messages
for select to authenticated using (sender_id = auth.uid() or recipient_id = auth.uid());

drop policy if exists "users manage own favorites" on public.user_favorites;
create policy "users manage own favorites" on public.user_favorites
for all to authenticated using (user_id = auth.uid()) with check (user_id = auth.uid());

drop policy if exists "users read own device registrations" on public.device_registrations;
create policy "users read own device registrations" on public.device_registrations
for select to authenticated using (user_id = auth.uid());

drop policy if exists "authenticated read active announcements" on public.announcements;
create policy "authenticated read active announcements" on public.announcements
for select to authenticated using (active = true);

-- Keine direkten INSERT/UPDATE/DELETE-Policies für Wallet, Chat, DMs,
-- Geräte oder Ankündigungen: die untenstehenden RPCs prüfen auth.uid().

-- ------------------------------------------------------------
-- BASIS-RPCs, die die vorhandene HTML-Datei direkt verwendet
-- ------------------------------------------------------------
create or replace function public.get_me()
returns jsonb language plpgsql security definer set search_path = public
as $$
declare p public.profiles;
begin
  if auth.uid() is null then raise exception 'Nicht angemeldet'; end if;
  update public.profiles set last_seen = now() where id = auth.uid();
  select * into p from public.profiles where id = auth.uid();
  if not found then raise exception 'Profil nicht gefunden'; end if;
  return to_jsonb(p) || jsonb_build_object('online', true, 'clan', null);
end;
$$;

create or replace function public.get_profile(uname text)
returns jsonb language plpgsql security definer set search_path = public
as $$
declare p public.profiles;
begin
  if auth.uid() is null then raise exception 'Nicht angemeldet'; end if;
  select * into p from public.profiles where lower(username) = lower(trim(uname));
  if not found then return null; end if;
  return to_jsonb(p) || jsonb_build_object('online', p.last_seen > now() - interval '2 minutes', 'clan', null);
end;
$$;

create or replace function public.set_bio(t text)
returns jsonb language plpgsql security definer set search_path = public
as $$
begin
  if auth.uid() is null then raise exception 'Nicht angemeldet'; end if;
  update public.profiles set bio = left(coalesce(t,''),80) where id = auth.uid();
  return jsonb_build_object('ok', true);
end;
$$;

create or replace function public.leaderboard()
returns jsonb language sql stable security definer set search_path = public
as $$
  select jsonb_build_object(
    'rich', coalesce((select jsonb_agg(to_jsonb(x)) from (
      select username, balance, avatar, color, role, title from public.profiles
      order by balance desc limit 50
    ) x), '[]'::jsonb),
    'wager', '[]'::jsonb
  );
$$;

create or replace function public.chat_list(chan text default 'global')
returns table(id bigint, username text, avatar text, color text, role text, title text, msg text, created_at timestamptz)
language plpgsql stable security definer set search_path = public
as $$
begin
  if auth.uid() is null then raise exception 'Nicht angemeldet'; end if;
  if chan not in ('global','admin') then raise exception 'Ungültiger Chat-Kanal'; end if;
  if chan = 'admin' and not exists(select 1 from public.profiles where id=auth.uid() and role in ('admin','mod')) then
    raise exception 'Keine Berechtigung';
  end if;
  return query
    select c.id,p.username,p.avatar,p.color,p.role,p.title,c.message,c.created_at
    from public.chat_messages c join public.profiles p on p.id=c.user_id
    where c.channel=chan order by c.created_at desc limit 100;
end;
$$;

create or replace function public.chat_send(m text, chan text default 'global')
returns jsonb language plpgsql security definer set search_path = public
as $$
declare new_id bigint;
begin
  if auth.uid() is null then raise exception 'Nicht angemeldet'; end if;
  if chan not in ('global','admin') then raise exception 'Ungültiger Chat-Kanal'; end if;
  if chan='admin' and not exists(select 1 from public.profiles where id=auth.uid() and role in ('admin','mod')) then raise exception 'Keine Berechtigung'; end if;
  if length(trim(coalesce(m,''))) not between 1 and 2000 then raise exception 'Nachricht muss 1 bis 2000 Zeichen lang sein'; end if;
  insert into public.chat_messages(user_id,channel,message) values(auth.uid(),chan,trim(m)) returning id into new_id;
  return jsonb_build_object('ok',true,'id',new_id);
end;
$$;

create or replace function public.chat_delete(msg_id bigint)
returns jsonb language plpgsql security definer set search_path = public
as $$
begin
  if auth.uid() is null then raise exception 'Nicht angemeldet'; end if;
  delete from public.chat_messages c where c.id=msg_id and (
    c.user_id=auth.uid() or exists(select 1 from public.profiles p where p.id=auth.uid() and p.role in ('admin','mod'))
  );
  if not found then raise exception 'Nachricht nicht gefunden oder keine Berechtigung'; end if;
  return jsonb_build_object('ok',true);
end;
$$;

create or replace function public.dm_list(with_user text)
returns table(mine boolean, msg text, created_at timestamptz)
language plpgsql stable security definer set search_path = public
as $$
declare other_id uuid;
begin
  if auth.uid() is null then raise exception 'Nicht angemeldet'; end if;
  select id into other_id from public.profiles where lower(username)=lower(trim(with_user));
  if other_id is null then return; end if;
  return query select d.sender_id=auth.uid(),d.message,d.created_at
    from public.direct_messages d
    where (d.sender_id=auth.uid() and d.recipient_id=other_id)
       or (d.sender_id=other_id and d.recipient_id=auth.uid())
    order by d.created_at asc limit 200;
end;
$$;

create or replace function public.dm_send(to_user text, m text)
returns jsonb language plpgsql security definer set search_path = public
as $$
declare recipient uuid;
begin
  if auth.uid() is null then raise exception 'Nicht angemeldet'; end if;
  select id into recipient from public.profiles where lower(username)=lower(trim(to_user));
  if recipient is null then raise exception 'Benutzer nicht gefunden'; end if;
  if recipient=auth.uid() then raise exception 'Du kannst dir selbst keine Nachricht senden'; end if;
  if length(trim(coalesce(m,''))) not between 1 and 2000 then raise exception 'Nachricht muss 1 bis 2000 Zeichen lang sein'; end if;
  insert into public.direct_messages(sender_id,recipient_id,message) values(auth.uid(),recipient,trim(m));
  return jsonb_build_object('ok',true);
end;
$$;

create or replace function public.send_coins(to_user text, amount bigint)
returns jsonb language plpgsql security definer set search_path = public
as $$
declare recipient uuid; sender_balance bigint; recipient_balance bigint;
begin
  if auth.uid() is null then raise exception 'Nicht angemeldet'; end if;
  if amount is null or amount <= 0 or amount > 100000 then raise exception 'Ungültiger Betrag'; end if;
  select id into recipient from public.profiles where lower(username)=lower(trim(to_user));
  if recipient is null then raise exception 'Benutzer nicht gefunden'; end if;
  if recipient=auth.uid() then raise exception 'Du kannst dir selbst keine Coins senden'; end if;
  select balance into sender_balance from public.profiles where id=auth.uid() for update;
  if sender_balance < amount then raise exception 'Nicht genügend Coins'; end if;
  update public.profiles set balance=balance-amount where id=auth.uid() returning balance into sender_balance;
  update public.profiles set balance=balance+amount where id=recipient returning balance into recipient_balance;
  insert into public.wallet_ledger(user_id,amount,reason,related_user_id)
    values(auth.uid(),-amount,'gift_sent',recipient),(recipient,amount,'gift_received',auth.uid());
  return jsonb_build_object('ok',true,'balance',sender_balance,'recipient_balance',recipient_balance);
end;
$$;

create or replace function public.friends_list()
returns table(username text, avatar text, balance bigint, role text)
language sql stable security definer set search_path = public
as $$
  select p.username,p.avatar,p.balance,p.role
  from public.user_favorites f join public.profiles p on p.id=f.favorite_user_id
  where f.user_id=auth.uid() order by p.username;
$$;

create or replace function public.toggle_favorite(uname text)
returns jsonb language plpgsql security definer set search_path = public
as $$
declare other_id uuid;
begin
  if auth.uid() is null then raise exception 'Nicht angemeldet'; end if;
  select id into other_id from public.profiles where lower(username)=lower(trim(uname));
  if other_id is null or other_id=auth.uid() then raise exception 'Benutzer nicht gefunden'; end if;
  if exists(select 1 from public.user_favorites where user_id=auth.uid() and favorite_user_id=other_id) then
    delete from public.user_favorites where user_id=auth.uid() and favorite_user_id=other_id;
    return jsonb_build_object('favorite',false);
  else
    insert into public.user_favorites(user_id,favorite_user_id) values(auth.uid(),other_id) on conflict do nothing;
    return jsonb_build_object('favorite',true);
  end if;
end;
$$;

create or replace function public.get_announcement()
returns jsonb language sql stable security definer set search_path = public
as $$
  select coalesce((select jsonb_build_object('message',message,'active',active)
    from public.announcements where active=true order by updated_at desc limit 1),
    jsonb_build_object('message','','active',false));
$$;

-- Device IDs are stored only as SHA-256 hashes. Raw passwords are NEVER stored.
create or replace function public.check_device_reg(dev_id text)
returns jsonb language plpgsql security definer set search_path = public
as $$
begin
  if auth.uid() is not null then raise exception 'Diese Prüfung muss vor der Anmeldung erfolgen'; end if;
  if length(coalesce(dev_id,'')) < 8 then raise exception 'Ungültige Gerätekennung'; end if;
  return jsonb_build_object('ok',true);
end;
$$;

create or replace function public.record_device_reg(dev_id text, uid uuid)
returns jsonb language plpgsql security definer set search_path = public
as $$
begin
  if auth.uid() is null or auth.uid() <> uid then raise exception 'Keine Berechtigung'; end if;
  if length(coalesce(dev_id,'')) < 8 then raise exception 'Ungültige Gerätekennung'; end if;
  insert into public.device_registrations(user_id,device_id_hash)
  values(uid,encode(extensions.digest(dev_id,'sha256'),'hex'))
  on conflict(user_id,device_id_hash) do update set last_seen=now();
  return jsonb_build_object('ok',true);
end;
$$;

create or replace function public.record_device_login(dev_id text)
returns jsonb language plpgsql security definer set search_path = public
as $$
begin
  if auth.uid() is null then raise exception 'Nicht angemeldet'; end if;
  if length(coalesce(dev_id,'')) < 8 then raise exception 'Ungültige Gerätekennung'; end if;
  insert into public.device_registrations(user_id,device_id_hash)
  values(auth.uid(),encode(extensions.digest(dev_id,'sha256'),'hex'))
  on conflict(user_id,device_id_hash) do update set last_seen=now();
  return jsonb_build_object('ok',true);
end;
$$;

-- Kompatibilitätsfunktion: nimmt den alten Parameter entgegen, speichert ihn aber NICHT.
create or replace function public.save_reg_pass(uid uuid, raw_pass text)
returns jsonb language plpgsql security definer set search_path = public
as $$
begin
  if auth.uid() is null or auth.uid() <> uid then raise exception 'Keine Berechtigung'; end if;
  return jsonb_build_object('ok',true,'password_saved',false,'message','Passwort wird sicher von Supabase Auth verwaltet.');
end;
$$;

-- ------------------------------------------------------------
-- FUNKTIONSRECHTE
-- ------------------------------------------------------------
revoke all on all tables in schema public from anon, authenticated;
grant select on public.profiles to authenticated;
grant update (bio, avatar, color, title, last_game) on public.profiles to authenticated;
grant select on public.wallet_ledger to authenticated;
grant select on public.chat_messages to authenticated;
grant select on public.direct_messages to authenticated;
grant select, insert, delete on public.user_favorites to authenticated;
grant select on public.device_registrations to authenticated;
grant select on public.announcements to authenticated;
grant usage, select on all sequences in schema public to authenticated;

grant execute on function public.get_me() to authenticated;
grant execute on function public.get_profile(text) to authenticated;
grant execute on function public.set_bio(text) to authenticated;
grant execute on function public.leaderboard() to authenticated;
grant execute on function public.chat_list(text) to authenticated;
grant execute on function public.chat_send(text,text) to authenticated;
grant execute on function public.chat_delete(bigint) to authenticated;
grant execute on function public.dm_list(text) to authenticated;
grant execute on function public.dm_send(text,text) to authenticated;
grant execute on function public.send_coins(text,bigint) to authenticated;
grant execute on function public.friends_list() to authenticated;
grant execute on function public.toggle_favorite(text) to authenticated;
grant execute on function public.get_announcement() to authenticated;
grant execute on function public.check_device_reg(text) to anon, authenticated;
grant execute on function public.record_device_reg(text,uuid) to authenticated;
grant execute on function public.record_device_login(text) to authenticated;
grant execute on function public.save_reg_pass(uuid,text) to authenticated;

commit;

-- Nach dem Ausführen: Supabase Dashboard > Authentication > Providers > Email.
-- Für den Username-Login verwendet das HTML eine synthetische E-Mail-Adresse.
-- Falls Email-Bestätigung aktiv ist, muss diese Einstellung zur gewünschten
-- Registrierungslogik passen. Niemals den service_role-Key in HTML eintragen.
