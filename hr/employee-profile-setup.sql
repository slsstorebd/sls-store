-- SLS STORE HR: employee self-profile permissions
-- Run this in Supabase Dashboard > SQL Editor as project owner.
alter table public.hr_employees add column if not exists address text;

grant select on public.hr_employees to authenticated;
grant update (full_name, phone, address) on public.hr_employees to authenticated;

drop policy if exists "employee update own contact profile" on public.hr_employees;
create policy "employee update own contact profile"
on public.hr_employees
for update
to authenticated
using (auth_user_id = auth.uid())
with check (auth_user_id = auth.uid());

-- Admins retain management access through the existing is_hr_admin() policy.
-- Do not grant employees UPDATE on salary, department, position, active, or auth_user_id.
