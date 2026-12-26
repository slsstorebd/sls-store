-- SLS STORE HR: shared Admin-phone PIN attendance (not fingerprint biometric)
-- Run once in Supabase Dashboard > SQL Editor as project owner.
create extension if not exists pgcrypto with schema extensions;

alter table public.hr_employees
  add column if not exists attendance_pin_hash text;

create table if not exists public.hr_attendance_pin_attempts (
  employee_code text primary key,
  failed_count integer not null default 0,
  locked_until timestamptz,
  updated_at timestamptz not null default now()
);

alter table public.hr_attendance_pin_attempts enable row level security;
revoke all on public.hr_attendance_pin_attempts from anon, authenticated;

create or replace function public.hr_set_employee_attendance_pin(
  p_employee_id uuid,
  p_pin text
) returns void
language plpgsql
security definer
set search_path = public, extensions
as $$
begin
  if auth.uid() is null or not exists (
    select 1 from public.hr_profiles
    where id = auth.uid() and lower(trim(role)) = 'admin'
  ) then
    raise exception 'Only Main Admin can set employee attendance PINs';
  end if;

  if p_pin !~ '^[0-9]{6}$' then
    raise exception 'PIN must be exactly 6 digits';
  end if;

  update public.hr_employees
  set attendance_pin_hash = extensions.crypt(p_pin, extensions.gen_salt('bf'))
  where id = p_employee_id and active = true;

  if not found then
    raise exception 'Active employee not found';
  end if;
end;
$$;

create or replace function public.hr_shared_phone_attendance(
  p_employee_code text,
  p_pin text
) returns table(result text, employee_name text, punch_date date)
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_employee public.hr_employees%rowtype;
  v_code text := upper(trim(coalesce(p_employee_code, '')));
  v_failed integer;
  v_today date := (now() at time zone 'Asia/Dhaka')::date;
begin
  if auth.uid() is null or not exists (
    select 1 from public.hr_profiles
    where id = auth.uid() and lower(trim(role)) = 'admin'
  ) then
    raise exception 'Admin must be signed in on the shared phone';
  end if;

  if v_code = '' or p_pin is null or p_pin !~ '^[0-9]{6}$' then
    return query select 'invalid'::text, null::text, v_today;
    return;
  end if;

  perform 1 from public.hr_attendance_pin_attempts
    where employee_code = v_code and locked_until > now();
  if found then
    return query select 'locked'::text, null::text, v_today;
    return;
  end if;

  select * into v_employee
  from public.hr_employees
  where upper(employee_code) = v_code and active = true
  limit 1;

  if not found or v_employee.attendance_pin_hash is null
     or extensions.crypt(p_pin, v_employee.attendance_pin_hash) <> v_employee.attendance_pin_hash then
    insert into public.hr_attendance_pin_attempts(employee_code, failed_count, locked_until, updated_at)
    values (v_code, 1, null, now())
    on conflict (employee_code) do update
      set failed_count = case
            when public.hr_attendance_pin_attempts.locked_until is not null
             and public.hr_attendance_pin_attempts.locked_until <= now() then 1
            else public.hr_attendance_pin_attempts.failed_count + 1
          end,
          locked_until = case
            when (case
              when public.hr_attendance_pin_attempts.locked_until is not null
               and public.hr_attendance_pin_attempts.locked_until <= now() then 1
              else public.hr_attendance_pin_attempts.failed_count + 1
            end) >= 5 then now() + interval '15 minutes'
            else null
          end,
          updated_at = now()
      returning failed_count into v_failed;

    if v_failed >= 5 then
      return query select 'locked'::text, null::text, v_today;
    else
      return query select 'invalid'::text, null::text, v_today;
    end if;
    return;
  end if;

  delete from public.hr_attendance_pin_attempts where employee_code = v_code;

  if exists (
    select 1 from public.hr_attendance
    where employee_id = v_employee.id and attendance_date = v_today
  ) then
    return query select 'already_punched'::text, v_employee.full_name, v_today;
    return;
  end if;

  insert into public.hr_attendance(
    employee_id, attendance_date, check_in, status, method, verified
  ) values (
    v_employee.id, v_today, now(), 'present', 'shared_admin_phone_pin', true
  );

  return query select 'success'::text, v_employee.full_name, v_today;
end;
$$;

revoke all on function public.hr_set_employee_attendance_pin(uuid, text) from public, anon;
revoke all on function public.hr_shared_phone_attendance(text, text) from public, anon;
grant execute on function public.hr_set_employee_attendance_pin(uuid, text) to authenticated;
grant execute on function public.hr_shared_phone_attendance(text, text) to authenticated;
