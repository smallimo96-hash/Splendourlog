-- Splendourlogs catalogue availability and admin issue management
-- Run this migration in Supabase SQL Editor after schema.sql.

alter table public.services
  add column if not exists stock_status text not null default 'out_of_stock'
    check (stock_status in ('available','out_of_stock','temporarily_unavailable')),
  add column if not exists stock_quantity integer
    check (stock_quantity is null or stock_quantity >= 0),
  add column if not exists admin_note text;

-- Admin-only helper avoids querying profiles directly from policies (which can cause RLS recursion).
create or replace function public.is_current_user_admin()
returns boolean
language sql
stable
security definer
set search_path = public
as $$
  select exists (
    select 1 from public.profiles
    where id = auth.uid() and role = 'admin'
  );
$$;

revoke all on function public.is_current_user_admin() from public;
grant execute on function public.is_current_user_admin() to authenticated;

drop policy if exists "Admins can manage services" on public.services;
create policy "Admins can manage services" on public.services
for all to authenticated
using (public.is_current_user_admin())
with check (public.is_current_user_admin());

create table if not exists public.issue_reports (
  id uuid primary key default gen_random_uuid(),
  reported_by uuid references public.profiles(id) on delete set null,
  title text not null,
  description text not null,
  page_or_feature text,
  status text not null default 'open'
    check (status in ('open','investigating','fixed','closed')),
  admin_reply text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

alter table public.issue_reports enable row level security;

create policy "Customers can submit issue reports" on public.issue_reports
for insert to authenticated
with check (reported_by = auth.uid());

create policy "Customers can read own issue reports" on public.issue_reports
for select to authenticated
using (reported_by = auth.uid());

create policy "Admins can manage issue reports" on public.issue_reports
for all to authenticated
using (public.is_current_user_admin())
with check (public.is_current_user_admin());

-- Admin catalogue workflow:
-- 1. Edit a service name, country, supplier code, description and selling price.
-- 2. Set is_active=false to hide a listing.
-- 3. Set stock_status='available' or 'out_of_stock' to control purchase availability.
-- 4. Optional stock_quantity can track a known finite supply; leave NULL for supplier-managed stock.
--
-- Do not set a service to available until its supplier mapping and live availability are verified.
-- Admin can review issue_reports, add admin_reply, and change status to investigating/fixed/closed.
-- Assign the first admin role manually from a trusted SQL session after that owner account registers:
-- UPDATE public.profiles SET role='admin' WHERE email='YOUR_ADMIN_EMAIL';
