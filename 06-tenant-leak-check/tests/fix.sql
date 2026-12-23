drop policy logged_in on orders;
create policy own on orders for select using (user_id = auth.uid());
alter table invoices enable row level security;
create policy own on invoices for select using (user_id = auth.uid());
