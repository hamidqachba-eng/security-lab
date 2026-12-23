create role anon nologin;
create role authenticated nologin;
create role authenticator login noinherit;
grant anon, authenticated to authenticator;
create schema auth;
create function auth.uid() returns uuid language sql stable as
  $$ select nullif(current_setting('request.jwt.claims', true)::json->>'sub','')::uuid $$;
grant usage on schema auth, public to anon, authenticated;

create table notes    (id serial primary key, user_id uuid, body text);  -- correct
create table orders   (id serial primary key, user_id uuid, body text);  -- "any logged-in user" bug
create table invoices (id serial primary key, user_id uuid, body text);  -- RLS never enabled
create table drafts   (id serial primary key, user_id uuid, body text);  -- correct, but B has no data
create table products (id serial primary key, body text);                -- public on purpose
grant select on notes, orders, invoices, drafts, products to anon, authenticated;

alter table notes enable row level security;
create policy own on notes for select using (user_id = auth.uid());
alter table orders enable row level security;
create policy logged_in on orders for select using (auth.uid() is not null);
alter table drafts enable row level security;
create policy own on drafts for select using (user_id = auth.uid());

insert into notes(user_id, body) values
 ('aaaaaaaa-0000-0000-0000-000000000001','PRIVATE-NOTE-A'),('bbbbbbbb-0000-0000-0000-000000000002','PRIVATE-NOTE-B');
insert into orders(user_id, body) select user_id, 'PRIVATE-ORDER' from notes;
insert into invoices(user_id, body) select user_id, 'PRIVATE-INVOICE' from notes;
insert into drafts(user_id, body) values ('aaaaaaaa-0000-0000-0000-000000000001','PRIVATE-DRAFT-A');
insert into products(body) values ('mug');
