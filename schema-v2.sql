-- =====================================================================
-- 평택해성환경 공용 DB (haesung-field-db) v2 — 조직·사번·신상분리·로그인
-- 대상: haesung_contacts(85) / haesung_bases(74) / haesung_leaves(1) 보존
-- 원칙:
--   1) 기존 데이터는 절대 삭제·변경하지 않고 컬럼/테이블만 확장한다.
--   2) 민감 신상명세(haesung_employee_private)와 PIN/세션 테이블은 anon 차단.
--   3) 쓰기(휴가·맞교대)는 사원 세션 토큰 또는 관리자(auth.uid()) RPC만 허용.
--   4) 기존 앱(haesung-map / haesung-bases)의 조회(SELECT)는 그대로 동작.
-- ※ haesung_contacts.id 는 text 이므로 하위 FK도 모두 text 로 맞춘다.
-- ※ 관리자 등록: Supabase Auth 사용자 생성 후
--    insert into public.haesung_admins(user_id, email, name)
--    select id, email, '관리자이름' from auth.users where email = '관리자이메일';
-- =====================================================================

-- 0) 확장 함수 (pgcrypto: Supabase extensions 스키마)
create extension if not exists pgcrypto with schema extensions;

-- ---------------------------------------------------------------------
-- 1) 팀(9개) 신설
-- ---------------------------------------------------------------------
create table if not exists public.haesung_teams (
  id uuid primary key default gen_random_uuid(),
  code text not null unique,
  name text not null unique,
  color text not null default '#64748b',
  sort_order integer not null default 0,
  is_active boolean not null default true,
  created_at timestamptz not null default now()
);

insert into public.haesung_teams (code, name, color, sort_order) values
  ('living',    '생활폐기물팀',   '#16a34a', 1),
  ('food',      '음식물팀',       '#d97706', 2),
  ('recycle',   '재활용폐기물팀', '#2563eb', 3),
  ('bulky',     '대형폐기물팀',   '#7c3aed', 4),
  ('transfer',  '적환장팀',       '#0f766e', 5),
  ('street',    '가로미화원팀',   '#db2777', 6),
  ('mobile',    '기동반',         '#dc2626', 7),
  ('office',    '사무실',         '#475569', 8),
  ('transport', '운반수송팀',     '#0891b2', 9)
on conflict do nothing;

-- ---------------------------------------------------------------------
-- 2) haesung_contacts 확장 (기존 85건 그대로)
-- ---------------------------------------------------------------------
alter table public.haesung_contacts add column if not exists emp_no text;
alter table public.haesung_contacts add column if not exists team_id uuid references public.haesung_teams(id) on delete set null;
alter table public.haesung_contacts add column if not exists employment_status text not null default '재직';

do $$
begin
  if not exists (
    select 1 from pg_constraint
    where conname = 'haesung_contacts_employment_status_check'
      and conrelid = 'public.haesung_contacts'::regclass
  ) then
    alter table public.haesung_contacts
      add constraint haesung_contacts_employment_status_check
      check (employment_status in ('재직', '휴직', '퇴사'));
  end if;
end $$;

create unique index if not exists uq_haesung_contacts_emp_no on public.haesung_contacts (emp_no);
create index if not exists idx_haesung_contacts_team_id on public.haesung_contacts (team_id);

-- 기존 85건 사번 일괄 부여: 기존 정렬순(sort_order) → HS-001 ~ HS-085
-- (추후 관리자가 실제 사번으로 수정 가능. 이미 값이 있는 행은 건드리지 않음)
with numbered as (
  select id, row_number() over (order by sort_order nulls last, name) as rn
  from public.haesung_contacts
)
update public.haesung_contacts c
   set emp_no = 'HS-' || lpad(n.rn::text, 3, '0')
  from numbered n
 where n.id = c.id
   and c.emp_no is null
   and not exists (
     select 1 from public.haesung_contacts x
     where x.emp_no = 'HS-' || lpad(n.rn::text, 3, '0')
   );

-- ---------------------------------------------------------------------
-- 3) 민감 신상명세 (관리자 전용, 완전 분리)
-- ---------------------------------------------------------------------
create table if not exists public.haesung_employee_private (
  employee_id text primary key references public.haesung_contacts(id) on delete cascade,
  birth_date date,
  resign_date date,
  emergency_contact text,
  emergency_relation text,
  address text,
  license_info text,
  hr_note text,
  updated_at timestamptz not null default now()
);

-- ---------------------------------------------------------------------
-- 4) 팀/구역/차량 배치 이력
-- ---------------------------------------------------------------------
create table if not exists public.haesung_assignments (
  id uuid primary key default gen_random_uuid(),
  employee_id text not null references public.haesung_contacts(id) on delete cascade,
  team_id uuid references public.haesung_teams(id) on delete set null,
  job_role text default '',
  zone text default '',
  vehicle text default '',
  start_date date not null default current_date,
  end_date date,
  is_current boolean not null default true,
  memo text,
  created_at timestamptz not null default now()
);

create index if not exists idx_haesung_assignments_employee on public.haesung_assignments (employee_id);
create index if not exists idx_haesung_assignments_team on public.haesung_assignments (team_id);

-- ---------------------------------------------------------------------
-- 5) 관리자 · 사원 PIN · 세션
-- ---------------------------------------------------------------------
create table if not exists public.haesung_admins (
  user_id uuid primary key references auth.users(id) on delete cascade,
  email text,
  name text,
  created_at timestamptz not null default now()
);

create table if not exists public.haesung_staff_credentials (
  employee_id text primary key references public.haesung_contacts(id) on delete cascade,
  pin_hash text not null,
  pin_set_at timestamptz not null default now(),
  failed_attempts integer not null default 0,
  locked_until timestamptz,
  updated_at timestamptz not null default now()
);

create table if not exists public.haesung_staff_sessions (
  token_hash text primary key,
  employee_id text not null references public.haesung_contacts(id) on delete cascade,
  expires_at timestamptz not null,
  created_at timestamptz not null default now()
);

create index if not exists idx_haesung_staff_sessions_emp on public.haesung_staff_sessions (employee_id);

-- ---------------------------------------------------------------------
-- 6) 권한 판별 · 세션 도우미 (SECURITY DEFINER) — 정책보다 먼저 생성
-- ---------------------------------------------------------------------
create or replace function public.haesung_is_admin()
returns boolean
language sql
stable
security definer
set search_path = public, pg_temp
as $$
  select exists (
    select 1 from public.haesung_admins a where a.user_id = auth.uid()
  );
$$;

create or replace function public.haesung_require_staff(p_token text)
returns text
language plpgsql
stable
security definer
set search_path = public, extensions, pg_temp
as $$
declare
  v_emp text;
begin
  if p_token is null or length(trim(p_token)) < 20 then
    raise exception '세션이 없습니다. 사원 로그인을 해 주세요.';
  end if;
  select s.employee_id into v_emp
    from public.haesung_staff_sessions s
    join public.haesung_contacts c on c.id = s.employee_id
   where s.token_hash = encode(extensions.digest(p_token, 'sha256'), 'hex')
     and s.expires_at > now()
     and c.deleted_at is null;
  if v_emp is null then
    raise exception '세션이 만료되었거나 올바르지 않습니다. 다시 로그인해 주세요.';
  end if;
  return v_emp;
end $$;

-- ---------------------------------------------------------------------
-- 7) RLS 정책 정리
-- ---------------------------------------------------------------------
-- 7-1) 기존 전체 허용 정책 제거
drop policy if exists "haesung_contacts_allow_all" on public.haesung_contacts;
drop policy if exists "haesung_leaves_allow_all" on public.haesung_leaves;
drop policy if exists "haesung_standby_shifts_allow_all" on public.haesung_standby_shifts;
drop policy if exists "haesung_standby_swaps_allow_all" on public.haesung_standby_swaps;

-- 7-2) haesung_contacts: 조회 공개 / 쓰기 관리자만
alter table public.haesung_contacts enable row level security;
drop policy if exists "haesung_contacts_select_public" on public.haesung_contacts;
create policy "haesung_contacts_select_public" on public.haesung_contacts
  for select to anon, authenticated using (true);
drop policy if exists "haesung_contacts_admin_all" on public.haesung_contacts;
create policy "haesung_contacts_admin_all" on public.haesung_contacts
  for all to authenticated using (public.haesung_is_admin()) with check (public.haesung_is_admin());

revoke all on public.haesung_contacts from public;
revoke insert, update, delete, truncate, references, trigger on public.haesung_contacts from anon;
grant select on public.haesung_contacts to anon;
grant select, insert, update, delete on public.haesung_contacts to authenticated;

-- 7-3) haesung_leaves: 조회 공개 / 쓰기 관리자 직접 또는 토큰 RPC
alter table public.haesung_leaves enable row level security;
drop policy if exists "haesung_leaves_select_public" on public.haesung_leaves;
create policy "haesung_leaves_select_public" on public.haesung_leaves
  for select to anon, authenticated using (true);
drop policy if exists "haesung_leaves_admin_all" on public.haesung_leaves;
create policy "haesung_leaves_admin_all" on public.haesung_leaves
  for all to authenticated using (public.haesung_is_admin()) with check (public.haesung_is_admin());

revoke all on public.haesung_leaves from public;
revoke insert, update, delete, truncate, references, trigger on public.haesung_leaves from anon;
grant select on public.haesung_leaves to anon;
grant select, insert, update, delete on public.haesung_leaves to authenticated;

-- 7-4) haesung_standby_shifts: 조회 공개 / 쓰기 관리자만
alter table public.haesung_standby_shifts enable row level security;
drop policy if exists "haesung_standby_shifts_select_public" on public.haesung_standby_shifts;
create policy "haesung_standby_shifts_select_public" on public.haesung_standby_shifts
  for select to anon, authenticated using (true);
drop policy if exists "haesung_standby_shifts_admin_all" on public.haesung_standby_shifts;
create policy "haesung_standby_shifts_admin_all" on public.haesung_standby_shifts
  for all to authenticated using (public.haesung_is_admin()) with check (public.haesung_is_admin());

revoke all on public.haesung_standby_shifts from public;
revoke insert, update, delete, truncate, references, trigger on public.haesung_standby_shifts from anon;
grant select on public.haesung_standby_shifts to anon;
grant select, insert, update, delete on public.haesung_standby_shifts to authenticated;

-- 7-5) haesung_standby_swaps: 조회 공개 / 쓰기 관리자 직접 또는 토큰 RPC
alter table public.haesung_standby_swaps enable row level security;
drop policy if exists "haesung_standby_swaps_select_public" on public.haesung_standby_swaps;
create policy "haesung_standby_swaps_select_public" on public.haesung_standby_swaps
  for select to anon, authenticated using (true);
drop policy if exists "haesung_standby_swaps_admin_all" on public.haesung_standby_swaps;
create policy "haesung_standby_swaps_admin_all" on public.haesung_standby_swaps
  for all to authenticated using (public.haesung_is_admin()) with check (public.haesung_is_admin());

revoke all on public.haesung_standby_swaps from public;
revoke insert, update, delete, truncate, references, trigger on public.haesung_standby_swaps from anon;
grant select on public.haesung_standby_swaps to anon;
grant select, insert, update, delete on public.haesung_standby_swaps to authenticated;

-- 7-6) haesung_teams: 조회 공개 / 쓰기 관리자만
alter table public.haesung_teams enable row level security;
drop policy if exists "haesung_teams_select_public" on public.haesung_teams;
create policy "haesung_teams_select_public" on public.haesung_teams
  for select to anon, authenticated using (true);
drop policy if exists "haesung_teams_admin_all" on public.haesung_teams;
create policy "haesung_teams_admin_all" on public.haesung_teams
  for all to authenticated using (public.haesung_is_admin()) with check (public.haesung_is_admin());

revoke all on public.haesung_teams from public;
revoke all on public.haesung_teams from anon;
grant select on public.haesung_teams to anon;
grant select, insert, update, delete on public.haesung_teams to authenticated;

-- 7-7) haesung_employee_private: 관리자 전용 (anon 완전 차단)
alter table public.haesung_employee_private enable row level security;
drop policy if exists "haesung_employee_private_admin_all" on public.haesung_employee_private;
create policy "haesung_employee_private_admin_all" on public.haesung_employee_private
  for all to authenticated using (public.haesung_is_admin()) with check (public.haesung_is_admin());

revoke all on public.haesung_employee_private from public;
revoke all on public.haesung_employee_private from anon;
revoke all on public.haesung_employee_private from authenticated;
grant select, insert, update, delete on public.haesung_employee_private to authenticated;

-- 7-8) haesung_assignments: 관리자 전용
alter table public.haesung_assignments enable row level security;
drop policy if exists "haesung_assignments_admin_all" on public.haesung_assignments;
create policy "haesung_assignments_admin_all" on public.haesung_assignments
  for all to authenticated using (public.haesung_is_admin()) with check (public.haesung_is_admin());

revoke all on public.haesung_assignments from public;
revoke all on public.haesung_assignments from anon;
revoke all on public.haesung_assignments from authenticated;
grant select, insert, update, delete on public.haesung_assignments to authenticated;

-- 7-9) haesung_admins: 본인 행만 조회
alter table public.haesung_admins enable row level security;
drop policy if exists "haesung_admins_self_select" on public.haesung_admins;
create policy "haesung_admins_self_select" on public.haesung_admins
  for select to authenticated using (user_id = auth.uid());

revoke all on public.haesung_admins from public;
revoke all on public.haesung_admins from anon;
revoke all on public.haesung_admins from authenticated;
grant select on public.haesung_admins to authenticated;

-- 7-10) PIN/세션 테이블: anon·authenticated 직접 접근 전면 차단 (RPC 내부에서만)
alter table public.haesung_staff_credentials enable row level security;
alter table public.haesung_staff_sessions enable row level security;

revoke all on public.haesung_staff_credentials from public;
revoke all on public.haesung_staff_credentials from anon;
revoke all on public.haesung_staff_credentials from authenticated;
revoke all on public.haesung_staff_sessions from public;
revoke all on public.haesung_staff_sessions from anon;
revoke all on public.haesung_staff_sessions from authenticated;

-- ---------------------------------------------------------------------
-- 8) 사원 로그인 · 세션 RPC
-- ---------------------------------------------------------------------
create or replace function public.haesung_staff_login(p_emp_no text, p_pin text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions, pg_temp
as $$
declare
  c record;
  cred record;
  v_team record;
  v_token text;
  v_hash text;
  v_expires timestamptz := now() + interval '7 days';
  v_attempts integer;
begin
  if p_emp_no is null or length(trim(p_emp_no)) = 0 then
    return jsonb_build_object('ok', false, 'error', '사번을 입력해 주세요.');
  end if;
  if p_pin is null or p_pin !~ '^[0-9]{4,6}$' then
    return jsonb_build_object('ok', false, 'error', 'PIN은 4~6자리 숫자입니다.');
  end if;

  select * into c
    from public.haesung_contacts
   where emp_no is not null
     and upper(trim(emp_no)) = upper(trim(p_emp_no))
     and deleted_at is null
   limit 1;
  if c.id is null then
    return jsonb_build_object('ok', false, 'error', '사번 또는 PIN이 올바르지 않습니다.');
  end if;
  if c.employment_status = '퇴사' then
    return jsonb_build_object('ok', false, 'error', '퇴사 처리된 사원은 로그인할 수 없습니다.');
  end if;

  select * into cred from public.haesung_staff_credentials where employee_id = c.id for update;
  if cred.employee_id is null then
    return jsonb_build_object('ok', false, 'error', '아직 PIN이 발급되지 않았습니다. 관리자에게 발급을 요청하세요.');
  end if;
  if cred.locked_until is not null and cred.locked_until > now() then
    return jsonb_build_object('ok', false, 'error', 'PIN을 5회 잘못 입력하여 잠겼습니다. 10분 후에 다시 시도해 주세요.');
  end if;

  if cred.pin_hash <> extensions.crypt(p_pin, cred.pin_hash) then
    v_attempts := coalesce(cred.failed_attempts, 0) + 1;
    if v_attempts >= 5 then
      update public.haesung_staff_credentials
         set failed_attempts = 0,
             locked_until = now() + interval '10 minutes',
             updated_at = now()
       where employee_id = c.id;
      return jsonb_build_object('ok', false, 'error', 'PIN을 5회 잘못 입력하여 10분간 잠겼습니다.');
    else
      update public.haesung_staff_credentials
         set failed_attempts = v_attempts,
             locked_until = null,
             updated_at = now()
       where employee_id = c.id;
      return jsonb_build_object('ok', false, 'error',
        format('사번 또는 PIN이 올바르지 않습니다. (남은 시도 %s회)', 5 - v_attempts));
    end if;
  end if;

  -- 성공: 실패 횟수 초기화, 새 토큰 발급(해시만 저장)
  update public.haesung_staff_credentials
     set failed_attempts = 0,
         locked_until = null,
         updated_at = now()
   where employee_id = c.id;

  delete from public.haesung_staff_sessions where expires_at <= now();

  v_token := encode(extensions.gen_random_bytes(32), 'hex');
  v_hash := encode(extensions.digest(v_token, 'sha256'), 'hex');
  insert into public.haesung_staff_sessions (token_hash, employee_id, expires_at)
  values (v_hash, c.id, v_expires);

  select t.id, t.name, t.color, t.code into v_team
    from public.haesung_teams t where t.id = c.team_id;

  return jsonb_build_object(
    'ok', true,
    'token', v_token,
    'employee_id', c.id,
    'emp_no', c.emp_no,
    'name', c.name,
    'team_id', c.team_id,
    'team_name', v_team.name,
    'team_color', v_team.color,
    'team_code', v_team.code,
    'job_role', c.job_role,
    'employment_status', c.employment_status,
    'expires_at', v_expires
  );
end $$;

create or replace function public.haesung_staff_whoami(p_token text)
returns jsonb
language plpgsql
stable
security definer
set search_path = public, extensions, pg_temp
as $$
declare
  r record;
begin
  if p_token is null or length(trim(p_token)) < 20 then
    return jsonb_build_object('ok', false);
  end if;
  select c.id as employee_id, c.emp_no, c.name, c.team_id,
         t.name as team_name, t.color as team_color, t.code as team_code,
         c.job_role, c.employment_status, s.expires_at
    into r
    from public.haesung_staff_sessions s
    join public.haesung_contacts c on c.id = s.employee_id
    left join public.haesung_teams t on t.id = c.team_id
   where s.token_hash = encode(extensions.digest(p_token, 'sha256'), 'hex')
     and s.expires_at > now()
     and c.deleted_at is null;
  if r.employee_id is null then
    return jsonb_build_object('ok', false);
  end if;
  return jsonb_build_object(
    'ok', true,
    'employee_id', r.employee_id,
    'emp_no', r.emp_no,
    'name', r.name,
    'team_id', r.team_id,
    'team_name', r.team_name,
    'team_color', r.team_color,
    'team_code', r.team_code,
    'job_role', r.job_role,
    'employment_status', r.employment_status,
    'expires_at', r.expires_at
  );
end $$;

create or replace function public.haesung_staff_logout(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions, pg_temp
as $$
begin
  if p_token is not null and length(trim(p_token)) >= 20 then
    delete from public.haesung_staff_sessions
     where token_hash = encode(extensions.digest(p_token, 'sha256'), 'hex');
  end if;
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.haesung_staff_change_pin(p_token text, p_old_pin text, p_new_pin text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions, pg_temp
as $$
declare
  v_emp text;
  cred record;
begin
  v_emp := public.haesung_require_staff(p_token);
  if p_new_pin is null or p_new_pin !~ '^[0-9]{4,6}$' then
    return jsonb_build_object('ok', false, 'error', '새 PIN은 4~6자리 숫자여야 합니다.');
  end if;
  select * into cred from public.haesung_staff_credentials where employee_id = v_emp for update;
  if cred.employee_id is null or p_old_pin is null or cred.pin_hash <> extensions.crypt(p_old_pin, cred.pin_hash) then
    return jsonb_build_object('ok', false, 'error', '현재 PIN이 올바르지 않습니다.');
  end if;
  update public.haesung_staff_credentials
     set pin_hash = extensions.crypt(p_new_pin, extensions.gen_salt('bf', 10)),
         pin_set_at = now(),
         failed_attempts = 0,
         locked_until = null,
         updated_at = now()
   where employee_id = v_emp;
  return jsonb_build_object('ok', true);
end $$;

-- ---------------------------------------------------------------------
-- 9) 관리자 전용 RPC (PIN 발급/상태)
-- ---------------------------------------------------------------------
create or replace function public.haesung_admin_set_pin(p_employee_id text, p_new_pin text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions, pg_temp
as $$
declare
  c record;
begin
  if not public.haesung_is_admin() then
    raise exception '관리자 권한이 필요합니다.';
  end if;
  if p_new_pin is null or p_new_pin !~ '^[0-9]{4,6}$' then
    raise exception 'PIN은 4~6자리 숫자여야 합니다.';
  end if;
  select * into c from public.haesung_contacts where id = p_employee_id and deleted_at is null;
  if c.id is null then
    raise exception '사원을 찾을 수 없습니다.';
  end if;

  insert into public.haesung_staff_credentials (employee_id, pin_hash, pin_set_at, failed_attempts, locked_until, updated_at)
  values (c.id, extensions.crypt(p_new_pin, extensions.gen_salt('bf', 10)), now(), 0, null, now())
  on conflict (employee_id) do update
    set pin_hash = excluded.pin_hash,
        pin_set_at = now(),
        failed_attempts = 0,
        locked_until = null,
        updated_at = now();

  -- PIN 재설정 시 기존 로그인 세션은 모두 해제
  delete from public.haesung_staff_sessions where employee_id = c.id;

  return jsonb_build_object('ok', true, 'employee_id', c.id, 'emp_no', c.emp_no, 'name', c.name);
end $$;

create or replace function public.haesung_admin_pin_status()
returns table (employee_id text, has_pin boolean, pin_set_at timestamptz, locked_until timestamptz)
language plpgsql
stable
security definer
set search_path = public, extensions, pg_temp
as $$
begin
  if not public.haesung_is_admin() then
    raise exception '관리자 권한이 필요합니다.';
  end if;
  return query
    select c.id,
           (k.employee_id is not null) as has_pin,
           k.pin_set_at,
           k.locked_until
      from public.haesung_contacts c
      left join public.haesung_staff_credentials k on k.employee_id = c.id
     where c.deleted_at is null;
end $$;

-- ---------------------------------------------------------------------
-- 10) 휴가 RPC
-- ---------------------------------------------------------------------
create or replace function public.haesung_request_leave(
  p_token text,
  p_employee_id text,
  p_leave_date date,
  p_end_date date,
  p_leave_type text,
  p_days numeric,
  p_reason text,
  p_substitute_id text,
  p_substitute_name text,
  p_status text default '신청'
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions, pg_temp
as $$
declare
  v_staff text;
  v_admin boolean;
  v_target text;
  v_status text;
  v_end date;
  v_days numeric;
  c record;
  v_sub_name text;
  v_id text;
  v_approved_by text;
  v_approved_at timestamptz;
  v_row public.haesung_leaves%rowtype;
begin
  v_admin := public.haesung_is_admin();
  if p_token is not null and length(trim(p_token)) > 0 then
    v_staff := public.haesung_require_staff(p_token);
  end if;
  if v_staff is null and not v_admin then
    raise exception '로그인이 필요합니다.';
  end if;

  if v_staff is not null and not v_admin then
    if p_employee_id is not null and p_employee_id <> '' and p_employee_id <> v_staff then
      raise exception '본인 휴가만 신청할 수 있습니다.';
    end if;
    v_target := v_staff;
    v_status := '신청';
  else
    v_target := p_employee_id;
    v_status := coalesce(nullif(trim(p_status), ''), '신청');
    if v_status not in ('신청', '확정', '반려') then
      raise exception '상태 값이 올바르지 않습니다.';
    end if;
  end if;

  select * into c from public.haesung_contacts where id = v_target and deleted_at is null;
  if c.id is null then
    raise exception '사원을 찾을 수 없습니다.';
  end if;

  if p_leave_date is null then
    raise exception '시작일을 입력해 주세요.';
  end if;
  v_end := coalesce(p_end_date, p_leave_date);
  if v_end < p_leave_date then
    raise exception '종료일이 시작일보다 빠릅니다.';
  end if;

  v_days := coalesce(p_days, 1);
  if v_days <= 0 then
    raise exception '차감 일수를 확인해 주세요.';
  end if;

  if p_substitute_id is not null and p_substitute_id <> '' then
    select name into v_sub_name from public.haesung_contacts where id = p_substitute_id and deleted_at is null;
  end if;

  if v_admin and v_status in ('확정', '반려') then
    select coalesce(nullif(name, ''), email, '관리자') into v_approved_by
      from public.haesung_admins where user_id = auth.uid();
    v_approved_at := now();
  end if;

  v_id := 'lv_' || (floor(extract(epoch from clock_timestamp()) * 1000))::bigint::text
          || '_' || substr(md5(random()::text || clock_timestamp()::text), 1, 5);

  insert into public.haesung_leaves (
    id, employee_id, employee_name, leave_date, end_date, leave_type, days, reason, status,
    substitute_id, substitute_name, approved_by, approved_at, created_at, updated_at
  ) values (
    v_id, c.id, c.name, p_leave_date, v_end, coalesce(nullif(trim(p_leave_type), ''), '연차'), v_days,
    coalesce(p_reason, ''), v_status,
    nullif(trim(coalesce(p_substitute_id, '')), ''),
    coalesce(v_sub_name, nullif(trim(coalesce(p_substitute_name, '')), '')),
    v_approved_by, v_approved_at, now(), now()
  )
  returning * into v_row;

  return jsonb_build_object('ok', true, 'leave', to_jsonb(v_row));
end $$;

create or replace function public.haesung_cancel_leave(p_token text, p_leave_id text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions, pg_temp
as $$
declare
  v_staff text;
  v_admin boolean;
  l public.haesung_leaves%rowtype;
begin
  v_admin := public.haesung_is_admin();
  if p_token is not null and length(trim(p_token)) > 0 then
    v_staff := public.haesung_require_staff(p_token);
  end if;
  if v_staff is null and not v_admin then
    raise exception '로그인이 필요합니다.';
  end if;

  select * into l from public.haesung_leaves where id = p_leave_id and deleted_at is null for update;
  if l.id is null then
    raise exception '휴가 기록을 찾을 수 없습니다.';
  end if;

  if v_staff is not null and not v_admin then
    if l.employee_id is distinct from v_staff then
      raise exception '본인의 휴가만 취소할 수 있습니다.';
    end if;
    if l.status <> '신청' then
      raise exception '아직 승인되지 않은 "신청" 상태의 휴가만 취소할 수 있습니다. 승인·반려된 휴가는 관리자에게 문의하세요.';
    end if;
  end if;

  update public.haesung_leaves
     set deleted_at = now(), updated_at = now()
   where id = p_leave_id;

  return jsonb_build_object('ok', true, 'id', p_leave_id);
end $$;

create or replace function public.haesung_admin_decide_leave(p_leave_id text, p_status text, p_approved_by text default null)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions, pg_temp
as $$
declare
  v_name text;
  v_row public.haesung_leaves%rowtype;
begin
  if not public.haesung_is_admin() then
    raise exception '관리자 권한이 필요합니다.';
  end if;
  if p_status not in ('확정', '반려', '신청') then
    raise exception '상태 값이 올바르지 않습니다.';
  end if;

  select coalesce(
           nullif(trim(coalesce(p_approved_by, '')), ''),
           (select coalesce(nullif(name, ''), email, '관리자') from public.haesung_admins where user_id = auth.uid()),
           '관리자'
         ) into v_name;

  update public.haesung_leaves
     set status = p_status,
         approved_by = case when p_status in ('확정', '반려') then v_name else approved_by end,
         approved_at = case when p_status in ('확정', '반려') then now() else approved_at end,
         updated_at = now()
   where id = p_leave_id and deleted_at is null
  returning * into v_row;

  if v_row.id is null then
    raise exception '휴가 기록을 찾을 수 없습니다.';
  end if;
  return jsonb_build_object('ok', true, 'leave', to_jsonb(v_row));
end $$;

-- ---------------------------------------------------------------------
-- 11) 기동반 대기조 맞교대 RPC (원자적 교환 로직 유지)
-- ---------------------------------------------------------------------
create or replace function public.haesung_accept_swap_core(p_swap_id uuid)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions, pg_temp
as $$
declare
  sw record;
  a record;
  b record;
  cancelled int := 0;
begin
  select * into sw from public.haesung_standby_swaps where id = p_swap_id for update;
  if not found then
    raise exception '변경 요청을 찾을 수 없습니다.';
  end if;
  if sw.status <> '요청' then
    raise exception '이미 처리된 요청입니다. (%)', sw.status;
  end if;

  select * into a from public.haesung_standby_shifts
   where shift_date = sw.requester_date and slot_no = sw.requester_slot for update;
  select * into b from public.haesung_standby_shifts
   where shift_date = sw.target_date and slot_no = sw.target_slot for update;

  if a is null or b is null then
    raise exception '맞교대할 근무 슬롯을 찾을 수 없습니다.';
  end if;
  if a.employee_id is distinct from sw.requester_id or a.employee_name is distinct from sw.requester_name
     or b.employee_id is distinct from sw.target_id or b.employee_name is distinct from sw.target_name then
    raise exception '요청 이후 근무자가 바뀌어 맞교대할 수 없습니다. 새로 요청해 주세요.';
  end if;

  -- 다른 날짜로 맞바꿀 때, 옮겨 간 날짜에 같은 사원이 이미 다른 번호로 배정돼 있으면 막는다.
  if sw.requester_date <> sw.target_date then
    if sw.requester_id is not null and exists (
      select 1 from public.haesung_standby_shifts x
       where x.shift_date = sw.target_date and x.id <> b.id and x.employee_id = sw.requester_id
    ) then
      raise exception '맞교대 후 같은 날짜에 같은 사원이 두 번 배정되어 수락할 수 없습니다.';
    end if;
    if sw.target_id is not null and exists (
      select 1 from public.haesung_standby_shifts x
       where x.shift_date = sw.requester_date and x.id <> a.id and x.employee_id = sw.target_id
    ) then
      raise exception '맞교대 후 같은 날짜에 같은 사원이 두 번 배정되어 수락할 수 없습니다.';
    end if;
  end if;

  -- 슬롯의 역할(1번=베테랑 자리)은 그대로 두고 근무자만 맞바꾼다.
  update public.haesung_standby_shifts
     set employee_id = b.employee_id, employee_name = b.employee_name, updated_at = now()
   where id = a.id;
  update public.haesung_standby_shifts
     set employee_id = a.employee_id, employee_name = a.employee_name, updated_at = now()
   where id = b.id;

  update public.haesung_standby_swaps
     set status = '수락', responded_at = now()
   where id = sw.id;

  -- 같은 슬롯을 걸고 대기 중이던 다른 요청은 충돌로 자동 취소
  update public.haesung_standby_swaps
     set status = '취소', responded_at = now(),
         reason = coalesce(reason, '') || ' [자동취소: 해당 슬롯이 다른 맞교대로 변경됨]'
   where id <> sw.id and status = '요청'
     and (
       (requester_date = sw.requester_date and requester_slot = sw.requester_slot) or
       (target_date = sw.requester_date and target_slot = sw.requester_slot) or
       (requester_date = sw.target_date and requester_slot = sw.target_slot) or
       (target_date = sw.target_date and target_slot = sw.target_slot)
     );
  get diagnostics cancelled = row_count;

  return jsonb_build_object('ok', true, 'swap_id', sw.id, 'cancelled_conflicts', cancelled);
end $$;

-- 기존 이름 호환: 관리자(auth.uid()) 전용 래퍼
create or replace function public.haesung_standby_accept_swap(p_swap_id uuid)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions, pg_temp
as $$
begin
  if not public.haesung_is_admin() then
    raise exception '관리자 권한이 필요합니다.';
  end if;
  return public.haesung_accept_swap_core(p_swap_id);
end $$;

create or replace function public.haesung_request_swap(
  p_token text,
  p_requester_date date,
  p_requester_slot smallint,
  p_target_date date,
  p_target_slot smallint,
  p_reason text
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions, pg_temp
as $$
declare
  v_staff text;
  v_admin boolean;
  a record;
  b record;
  v_row public.haesung_standby_swaps%rowtype;
begin
  v_admin := public.haesung_is_admin();
  if p_token is not null and length(trim(p_token)) > 0 then
    v_staff := public.haesung_require_staff(p_token);
  end if;
  if v_staff is null and not v_admin then
    raise exception '로그인이 필요합니다.';
  end if;

  if p_requester_date = p_target_date and p_requester_slot = p_target_slot then
    raise exception '서로 다른 두 근무를 선택해 주세요.';
  end if;

  select * into a from public.haesung_standby_shifts
   where shift_date = p_requester_date and slot_no = p_requester_slot for update;
  select * into b from public.haesung_standby_shifts
   where shift_date = p_target_date and slot_no = p_target_slot for update;
  if a.id is null or b.id is null then
    raise exception '맞교대할 근무 슬롯을 찾을 수 없습니다.';
  end if;

  if v_staff is not null and not v_admin and a.employee_id is distinct from v_staff then
    raise exception '본인 근무만 변경 요청할 수 있습니다.';
  end if;
  if a.employee_id is not null and a.employee_id = b.employee_id then
    raise exception '같은 사원의 근무끼리는 바꿀 필요가 없습니다.';
  end if;

  if a.shift_date <> b.shift_date then
    if a.employee_id is not null and exists (
      select 1 from public.haesung_standby_shifts x
       where x.shift_date = b.shift_date and x.slot_no <> b.slot_no and x.employee_id = a.employee_id
    ) then
      raise exception '% 날짜에 이미 다른 번호로 배정되어 있어 맞교대할 수 없습니다.', b.shift_date;
    end if;
    if b.employee_id is not null and exists (
      select 1 from public.haesung_standby_shifts x
       where x.shift_date = a.shift_date and x.slot_no <> a.slot_no and x.employee_id = b.employee_id
    ) then
      raise exception '% 날짜에 이미 다른 번호로 배정되어 있어 맞교대할 수 없습니다.', a.shift_date;
    end if;
  end if;

  if exists (
    select 1 from public.haesung_standby_swaps s
     where s.status = '요청'
       and (
         (s.requester_date = a.shift_date and s.requester_slot = a.slot_no and s.target_date = b.shift_date and s.target_slot = b.slot_no) or
         (s.requester_date = b.shift_date and s.requester_slot = b.slot_no and s.target_date = a.shift_date and s.target_slot = a.slot_no)
       )
  ) then
    raise exception '같은 두 근무에 대한 진행 중인 요청이 이미 있습니다.';
  end if;

  insert into public.haesung_standby_swaps (
    requester_id, requester_name, requester_date, requester_slot,
    target_id, target_name, target_date, target_slot, reason, status
  ) values (
    a.employee_id, a.employee_name, a.shift_date, a.slot_no,
    b.employee_id, b.employee_name, b.shift_date, b.slot_no,
    nullif(trim(coalesce(p_reason, '')), ''), '요청'
  )
  returning * into v_row;

  return jsonb_build_object('ok', true, 'swap', to_jsonb(v_row));
end $$;

create or replace function public.haesung_respond_swap(p_token text, p_swap_id uuid, p_action text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions, pg_temp
as $$
declare
  v_staff text;
  v_admin boolean;
  sw record;
  v_status text;
begin
  v_admin := public.haesung_is_admin();
  if p_token is not null and length(trim(p_token)) > 0 then
    v_staff := public.haesung_require_staff(p_token);
  end if;
  if v_staff is null and not v_admin then
    raise exception '로그인이 필요합니다.';
  end if;

  select * into sw from public.haesung_standby_swaps where id = p_swap_id;
  if sw.id is null then
    raise exception '변경 요청을 찾을 수 없습니다.';
  end if;

  if p_action = 'accept' then
    if v_staff is not null and not v_admin and sw.target_id is distinct from v_staff then
      raise exception '상대방(수락 대상)만 수락할 수 있습니다.';
    end if;
    return public.haesung_accept_swap_core(p_swap_id);
  elsif p_action in ('reject', 'cancel') then
    if sw.status <> '요청' then
      raise exception '이미 처리된 요청입니다. (%)', sw.status;
    end if;
    if v_staff is not null and not v_admin then
      if p_action = 'reject' and sw.target_id is distinct from v_staff then
        raise exception '받은 요청만 거절할 수 있습니다.';
      end if;
      if p_action = 'cancel' and sw.requester_id is distinct from v_staff then
        raise exception '본인이 보낸 요청만 취소할 수 있습니다.';
      end if;
    end if;
    v_status := case p_action when 'reject' then '거절' else '취소' end;
    update public.haesung_standby_swaps
       set status = v_status, responded_at = now()
     where id = p_swap_id and status = '요청';
    return jsonb_build_object('ok', true, 'swap_id', p_swap_id, 'status', v_status);
  else
    raise exception '알 수 없는 동작입니다.';
  end if;
end $$;

-- ---------------------------------------------------------------------
-- 12) 함수 실행 권한
-- ---------------------------------------------------------------------
revoke all on function public.haesung_is_admin() from public;
grant execute on function public.haesung_is_admin() to anon, authenticated;

revoke all on function public.haesung_require_staff(text) from public, anon, authenticated;
revoke all on function public.haesung_accept_swap_core(uuid) from public, anon, authenticated;

revoke all on function public.haesung_staff_login(text, text) from public;
grant execute on function public.haesung_staff_login(text, text) to anon, authenticated;
revoke all on function public.haesung_staff_whoami(text) from public;
grant execute on function public.haesung_staff_whoami(text) to anon, authenticated;
revoke all on function public.haesung_staff_logout(text) from public;
grant execute on function public.haesung_staff_logout(text) to anon, authenticated;
revoke all on function public.haesung_staff_change_pin(text, text, text) from public;
grant execute on function public.haesung_staff_change_pin(text, text, text) to anon, authenticated;

revoke all on function public.haesung_admin_set_pin(text, text) from public, anon;
grant execute on function public.haesung_admin_set_pin(text, text) to authenticated;
revoke all on function public.haesung_admin_pin_status() from public, anon;
grant execute on function public.haesung_admin_pin_status() to authenticated;
revoke all on function public.haesung_admin_decide_leave(text, text, text) from public, anon;
grant execute on function public.haesung_admin_decide_leave(text, text, text) to authenticated;

revoke all on function public.haesung_request_leave(text, text, date, date, text, numeric, text, text, text, text) from public;
grant execute on function public.haesung_request_leave(text, text, date, date, text, numeric, text, text, text, text) to anon, authenticated;
revoke all on function public.haesung_cancel_leave(text, text) from public;
grant execute on function public.haesung_cancel_leave(text, text) to anon, authenticated;
revoke all on function public.haesung_request_swap(text, date, smallint, date, smallint, text) from public;
grant execute on function public.haesung_request_swap(text, date, smallint, date, smallint, text) to anon, authenticated;
revoke all on function public.haesung_respond_swap(text, uuid, text) from public;
grant execute on function public.haesung_respond_swap(text, uuid, text) to anon, authenticated;

revoke all on function public.haesung_standby_accept_swap(uuid) from public, anon;
grant execute on function public.haesung_standby_accept_swap(uuid) to authenticated;

-- ---------------------------------------------------------------------
-- 13) 스키마 캐시 갱신
-- ---------------------------------------------------------------------
notify pgrst, 'reload schema';
