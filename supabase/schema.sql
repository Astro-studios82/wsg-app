
-- ==========================================
-- WSG DATABASE SETUP
-- ==========================================

create extension if not exists pgcrypto;

-- USER PROFILES
create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  username text unique not null,
  display_name text not null,
  created_at timestamptz default now()
);

-- AUTOMATICALLY CREATE PROFILE AFTER SIGNUP
create or replace function public.handle_new_user()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  insert into public.profiles (id, username, display_name)
  values (
    new.id,
    lower(coalesce(new.raw_user_meta_data->>'username', 'user_' || substr(new.id::text, 1, 8))),
    coalesce(new.raw_user_meta_data->>'display_name', 'WSG User')
  );
  return new;
end;
$$;

drop trigger if exists on_auth_user_created on auth.users;

create trigger on_auth_user_created
after insert on auth.users
for each row execute procedure public.handle_new_user();

-- FRIEND REQUESTS
create table if not exists public.friendships (
  id uuid primary key default gen_random_uuid(),
  requester_id uuid not null references public.profiles(id) on delete cascade,
  addressee_id uuid not null references public.profiles(id) on delete cascade,
  status text not null default 'pending'
    check (status in ('pending', 'accepted', 'rejected')),
  created_at timestamptz default now(),
  unique (requester_id, addressee_id),
  check (requester_id <> addressee_id)
);

-- CONVERSATIONS
create table if not exists public.conversations (
  id uuid primary key default gen_random_uuid(),
  name text,
  is_group boolean not null default false,
  created_at timestamptz default now()
);

-- CONVERSATION MEMBERS
create table if not exists public.conversation_members (
  id uuid primary key default gen_random_uuid(),
  conversation_id uuid not null references public.conversations(id) on delete cascade,
  user_id uuid not null references public.profiles(id) on delete cascade,
  joined_at timestamptz default now(),
  unique (conversation_id, user_id)
);

-- MESSAGES
create table if not exists public.messages (
  id uuid primary key default gen_random_uuid(),
  conversation_id uuid not null references public.conversations(id) on delete cascade,
  sender_id uuid not null references public.profiles(id) on delete cascade,
  content text not null check (char_length(content) <= 2000),
  created_at timestamptz default now()
);

-- ENABLE SECURITY
alter table public.profiles enable row level security;
alter table public.friendships enable row level security;
alter table public.conversations enable row level security;
alter table public.conversation_members enable row level security;
alter table public.messages enable row level security;

-- PROFILE POLICIES
create policy "Profiles can be viewed by signed in users"
on public.profiles for select
to authenticated
using (true);

create policy "Users can update their own profile"
on public.profiles for update
to authenticated
using (auth.uid() = id)
with check (auth.uid() = id);

-- FRIENDSHIP POLICIES
create policy "Users can view their own friendships"
on public.friendships for select
to authenticated
using (
  auth.uid() = requester_id or auth.uid() = addressee_id
);

create policy "Users can send friend requests"
on public.friendships for insert
to authenticated
with check (
  auth.uid() = requester_id
  and requester_id <> addressee_id
);

create policy "Recipients can respond to requests"
on public.friendships for update
to authenticated
using (auth.uid() = addressee_id)
with check (auth.uid() = addressee_id);

create policy "Participants can remove friendships"
on public.friendships for delete
to authenticated
using (
  auth.uid() = requester_id or auth.uid() = addressee_id
);

-- CONVERSATION POLICIES
create policy "Members can view conversations"
on public.conversations for select
to authenticated
using (
  exists (
    select 1 from public.conversation_members cm
    where cm.conversation_id = id
    and cm.user_id = auth.uid()
  )
);

create policy "Signed in users can create conversations"
on public.conversations for insert
to authenticated
with check (true);

-- MEMBER POLICIES
create policy "Members can view group members"
on public.conversation_members for select
to authenticated
using (
  exists (
    select 1 from public.conversation_members own
    where own.conversation_id = conversation_members.conversation_id
    and own.user_id = auth.uid()
  )
);

create policy "Users can join conversations"
on public.conversation_members for insert
to authenticated
with check (
  user_id = auth.uid()
  or exists (
    select 1 from public.conversation_members own
    where own.conversation_id = conversation_members.conversation_id
    and own.user_id = auth.uid()
  )
);

-- MESSAGE POLICIES
create policy "Conversation members can read messages"
on public.messages for select
to authenticated
using (
  exists (
    select 1 from public.conversation_members cm
    where cm.conversation_id = messages.conversation_id
    and cm.user_id = auth.uid()
  )
);

create policy "Conversation members can send messages"
on public.messages for insert
to authenticated
with check (
  sender_id = auth.uid()
  and exists (
    select 1 from public.conversation_members cm
    where cm.conversation_id = messages.conversation_id
    and cm.user_id = auth.uid()
  )
);

-- ENABLE REALTIME FOR MESSAGES
alter table public.messages replica identity full;

do $$
begin
  alter publication supabase_realtime add table public.messages;
exception
  when duplicate_object then null;
  when undefined_object then null;
end $$;

