-- Splendourlogs starter database schema
-- Run in a new Supabase project's SQL Editor only after reviewing.
-- Wallet balances are derived from ledger entries; customers cannot edit their own balance.

create extension if not exists pgcrypto;

create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  email text,
  display_name text,
  role text not null default 'customer' check (role in ('customer','admin')),
  created_at timestamptz not null default now()
);

create table if not exists public.services (
  id uuid primary key default gen_random_uuid(),
  name text not null,
  country_name text not null,
  country_code text,
  provider_service_code text,
  description text,
  price_ngn numeric(12,2),
  is_active boolean not null default false,
  created_at timestamptz not null default now()
);

create table if not exists public.wallet_transactions (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references public.profiles(id) on delete cascade,
  amount_ngn numeric(12,2) not null check (amount_ngn <> 0),
  transaction_type text not null check (transaction_type in ('deposit','purchase','refund','adjustment')),
  status text not null default 'pending' check (status in ('pending','approved','rejected','completed')),
  reference text unique,
  description text,
  created_at timestamptz not null default now()
);

create table if not exists public.number_orders (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references public.profiles(id) on delete cascade,
  service_id uuid references public.services(id),
  supplier_order_id text,
  phone_number text,
  amount_ngn numeric(12,2) not null check (amount_ngn >= 0),
  status text not null default 'pending' check (status in ('pending','processing','received','cancelled','failed')),
  created_at timestamptz not null default now()
);

create table if not exists public.sms_messages (
  id uuid primary key default gen_random_uuid(),
  order_id uuid not null references public.number_orders(id) on delete cascade,
  message_text text not null,
  sender text,
  received_at timestamptz not null default now()
);

create table if not exists public.payment_requests (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references public.profiles(id) on delete cascade,
  amount_ngn numeric(12,2) not null check (amount_ngn > 0),
  payment_reference text,
  proof_url text,
  status text not null default 'pending' check (status in ('pending','approved','rejected')),
  created_at timestamptz not null default now()
);

create or replace function public.handle_new_user()
returns trigger language plpgsql security definer set search_path = public
as $$
begin
  insert into public.profiles (id, email, display_name)
  values (new.id, new.email, coalesce(new.raw_user_meta_data->>'full_name',''));
  return new;
end;
$$;

drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created after insert on auth.users
for each row execute procedure public.handle_new_user();

create or replace function public.wallet_balance(p_user_id uuid)
returns numeric language sql stable security definer set search_path = public
as $$
  select coalesce(sum(
    case
      when transaction_type = 'deposit' and status in ('approved','completed') then amount_ngn
      when transaction_type = 'refund' and status in ('approved','completed') then amount_ngn
      when transaction_type = 'adjustment' and status in ('approved','completed') then amount_ngn
      when transaction_type = 'purchase' and status = 'completed' then amount_ngn
      else 0
    end
  ),0)
  from public.wallet_transactions
  where user_id = p_user_id;
$$;

alter table public.profiles enable row level security;
alter table public.services enable row level security;
alter table public.wallet_transactions enable row level security;
alter table public.number_orders enable row level security;
alter table public.sms_messages enable row level security;
alter table public.payment_requests enable row level security;

create policy "Customers can read own profile" on public.profiles
for select to authenticated using (id = auth.uid());
create policy "Customers can update own basic profile" on public.profiles
for update to authenticated using (id = auth.uid()) with check (id = auth.uid() and role = 'customer');

create policy "Anyone can read active services" on public.services
for select using (is_active = true);

create policy "Customers can read own wallet transactions" on public.wallet_transactions
for select to authenticated using (user_id = auth.uid());
create policy "Customers can read own orders" on public.number_orders
for select to authenticated using (user_id = auth.uid());
create policy "Customers can read SMS for own orders" on public.sms_messages
for select to authenticated using (
  exists (select 1 from public.number_orders o where o.id = order_id and o.user_id = auth.uid())
);
create policy "Customers can read own payment requests" on public.payment_requests
for select to authenticated using (user_id = auth.uid());
create policy "Customers can submit payment requests" on public.payment_requests
for insert to authenticated with check (user_id = auth.uid() and status = 'pending');

-- IMPORTANT:
-- Do not grant customers direct INSERT/UPDATE access to wallet_transactions or number_orders.
-- Trusted server-side functions (e.g. Cloudflare Worker) must validate payments,
-- debit wallets atomically, call the number supplier, and write order/SMS records.
-- Set admin roles manually from a trusted SQL session; never expose the service-role key.
