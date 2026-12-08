-- Admin review and manual wallet funding
-- Apply after supabase/schema.sql in Supabase SQL Editor.

create policy "Admins can read all profiles" on public.profiles
for select to authenticated
using (exists (select 1 from public.profiles me where me.id = auth.uid() and me.role = 'admin'));

create policy "Admins can manage services" on public.services
for all to authenticated
using (exists (select 1 from public.profiles me where me.id = auth.uid() and me.role = 'admin'))
with check (exists (select 1 from public.profiles me where me.id = auth.uid() and me.role = 'admin'));

create policy "Admins can review wallet transactions" on public.wallet_transactions
for select to authenticated
using (exists (select 1 from public.profiles me where me.id = auth.uid() and me.role = 'admin'));

create policy "Admins can review orders" on public.number_orders
for select to authenticated
using (exists (select 1 from public.profiles me where me.id = auth.uid() and me.role = 'admin'));

create policy "Admins can review payment requests" on public.payment_requests
for select to authenticated
using (exists (select 1 from public.profiles me where me.id = auth.uid() and me.role = 'admin'));

create policy "Admins can update payment requests" on public.payment_requests
for update to authenticated
using (exists (select 1 from public.profiles me where me.id = auth.uid() and me.role = 'admin'))
with check (exists (select 1 from public.profiles me where me.id = auth.uid() and me.role = 'admin'));

create or replace function public.approve_wallet_deposit(p_request_id uuid)
returns void
language plpgsql
security definer
set search_path = public
as $$
declare
  v_request public.payment_requests%rowtype;
begin
  if not exists (select 1 from public.profiles where id = auth.uid() and role = 'admin') then
    raise exception 'Only an admin can approve deposits';
  end if;

  select * into v_request
  from public.payment_requests
  where id = p_request_id
  for update;

  if not found then
    raise exception 'Payment request not found';
  end if;

  if v_request.status <> 'pending' then
    raise exception 'This payment request has already been reviewed';
  end if;

  insert into public.wallet_transactions
    (user_id, amount_ngn, transaction_type, status, reference, description)
  values
    (v_request.user_id, v_request.amount_ngn, 'deposit', 'approved',
     'manual-deposit-' || v_request.id::text,
     'Manual Moniepoint transfer approved by admin');

  update public.payment_requests
  set status = 'approved'
  where id = p_request_id;
end;
$$;

revoke all on function public.approve_wallet_deposit(uuid) from public;
grant execute on function public.approve_wallet_deposit(uuid) to authenticated;

create or replace function public.reject_wallet_deposit(p_request_id uuid)
returns void
language plpgsql
security definer
set search_path = public
as $$
begin
  if not exists (select 1 from public.profiles where id = auth.uid() and role = 'admin') then
    raise exception 'Only an admin can reject deposits';
  end if;

  update public.payment_requests
  set status = 'rejected'
  where id = p_request_id and status = 'pending';

  if not found then
    raise exception 'Pending payment request not found';
  end if;
end;
$$;

revoke all on function public.reject_wallet_deposit(uuid) from public;
grant execute on function public.reject_wallet_deposit(uuid) to authenticated;

-- Keep admin role assignment manual and trusted:
-- UPDATE public.profiles SET role = 'admin' WHERE email = 'YOUR_ADMIN_EMAIL';
-- Run that statement only after the owner account has registered.
