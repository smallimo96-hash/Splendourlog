-- Splendourlogs security and product catalogue migration
-- Run once in Supabase SQL Editor after the three existing SQL files.

-- Secure the wallet balance function: customers may only request their own balance.
create or replace function public.wallet_balance(p_user_id uuid)
returns numeric
language plpgsql
stable
security definer
set search_path = public
as $$
begin
  if auth.uid() is null then
    raise exception 'Authentication required';
  end if;

  if p_user_id <> auth.uid() and not public.is_current_user_admin() then
    raise exception 'You may only view your own wallet balance';
  end if;

  return (
    select coalesce(sum(
      case
        when transaction_type in ('deposit','refund','adjustment')
          and status in ('approved','completed') then amount_ngn
        when transaction_type = 'purchase' and status = 'completed' then amount_ngn
        else 0
      end
    ), 0)
    from public.wallet_transactions
    where user_id = p_user_id
  );
end;
$$;

revoke all on function public.wallet_balance(uuid) from public;
grant execute on function public.wallet_balance(uuid) to authenticated;

-- Replace admin policies that queried profiles directly, avoiding RLS recursion.
drop policy if exists "Admins can read all profiles" on public.profiles;
create policy "Admins can read all profiles" on public.profiles
for select to authenticated using (public.is_current_user_admin());

drop policy if exists "Admins can manage services" on public.services;
create policy "Admins can manage services" on public.services
for all to authenticated
using (public.is_current_user_admin())
with check (public.is_current_user_admin());

drop policy if exists "Admins can review wallet transactions" on public.wallet_transactions;
create policy "Admins can review wallet transactions" on public.wallet_transactions
for select to authenticated using (public.is_current_user_admin());

drop policy if exists "Admins can review orders" on public.number_orders;
create policy "Admins can review orders" on public.number_orders
for select to authenticated using (public.is_current_user_admin());

drop policy if exists "Admins can review payment requests" on public.payment_requests;
create policy "Admins can review payment requests" on public.payment_requests
for select to authenticated using (public.is_current_user_admin());

drop policy if exists "Admins can update payment requests" on public.payment_requests;
create policy "Admins can update payment requests" on public.payment_requests
for update to authenticated
using (public.is_current_user_admin())
with check (public.is_current_user_admin());

drop policy if exists "Admins can manage issue reports" on public.issue_reports;
create policy "Admins can manage issue reports" on public.issue_reports
for all to authenticated
using (public.is_current_user_admin())
with check (public.is_current_user_admin());

-- General product catalogue for the storefront (including Facebook pages).
create table if not exists public.products (
  id uuid primary key default gen_random_uuid(),
  name text not null,
  category text not null default 'other',
  description text,
  price_ngn numeric(12,2) not null check (price_ngn >= 0),
  is_active boolean not null default true,
  stock_status text not null default 'available'
    check (stock_status in ('available','out_of_stock','temporarily_unavailable')),
  stock_quantity integer check (stock_quantity is null or stock_quantity >= 0),
  fulfilment_note text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

alter table public.products enable row level security;

drop policy if exists "Anyone can read active products" on public.products;
create policy "Anyone can read active products" on public.products
for select using (is_active = true);

drop policy if exists "Admins can manage products" on public.products;
create policy "Admins can manage products" on public.products
for all to authenticated
using (public.is_current_user_admin())
with check (public.is_current_user_admin());

-- Starter catalogue. These are drafts until the admin confirms stock and fulfilment.
insert into public.products (name, category, description, price_ngn, is_active, stock_status, fulfilment_note)
select 'USA Number', 'virtual_number', 'USA virtual number. Availability and delivery are confirmed manually.', 5000, true, 'temporarily_unavailable', 'Do not promise instant delivery until a supplier is connected.'
where not exists (select 1 from public.products where name = 'USA Number');

insert into public.products (name, category, description, price_ngn, is_active, stock_status, fulfilment_note)
select 'Facebook Page', 'social_account', 'Facebook page. Details and delivery are confirmed manually.', 5000, true, 'temporarily_unavailable', 'Admin must verify the page and complete delivery manually.'
where not exists (select 1 from public.products where name = 'Facebook Page');

-- Admin-only role check is centralized in is_current_user_admin().
-- Never grant customers direct writes to wallet_transactions or number_orders.
