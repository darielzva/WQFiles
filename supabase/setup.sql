-- ============================================================
-- WQFiles / DM Files — Parches por defecto desde Supabase
-- Ejecutar en: Supabase Dashboard → SQL Editor → New query → Run
-- ============================================================

-- 1) Tabla de configuracion de la app (mantenimiento global)
create table if not exists public.app_config (
  id int primary key,
  maintenance bool not null default false,
  maintenance_message text not null default ''
);
insert into public.app_config (id, maintenance, maintenance_message)
values (1, false, '')
on conflict (id) do nothing;

-- 2) Catalogo de parches
create table if not exists public.patches (
  id text primary key,                    -- ej: 'holo-flash-v1'
  name text not null default '',          -- nombre visible (informativo)
  file_path text not null,                -- ruta en el bucket, ej: 'holo-flash.dm'
  file_ext text not null default 'dm',    -- 'dm' o '3105'
  version int not null default 1,         -- sube este numero para forzar re-descarga
  status text not null default 'active'   -- active | maintenance | hidden
    check (status in ('active','maintenance','hidden')),
  maintenance_message text not null default '',
  sort_order int not null default 0,
  created_at timestamptz not null default now()
);

-- 3) Lectura publica (la app solo LEE con la anon key)
alter table public.app_config enable row level security;
alter table public.patches enable row level security;

drop policy if exists "app_config lectura publica" on public.app_config;
create policy "app_config lectura publica"
  on public.app_config for select using (true);

drop policy if exists "patches lectura publica" on public.patches;
create policy "patches lectura publica"
  on public.patches for select using (true);

-- 3b) Permisos de tabla (sin esto: "permission denied" 403 aunque RLS deje pasar)
grant usage on schema public to anon, authenticated, service_role;
grant select on public.app_config, public.patches to anon, authenticated;
grant select, insert, update, delete on public.app_config, public.patches to service_role;

-- 4) Bucket PRIVADO de archivos de parches: sin la anon key no se descarga nada
--    (la app pide los archivos con su apikey; las URLs publicas directas no sirven)
insert into storage.buckets (id, name, public)
values ('patches', 'patches', false)
on conflict (id) do update set public = false;

drop policy if exists "patches lectura publica" on storage.objects;
drop policy if exists "patches lectura anon" on storage.objects;
create policy "patches lectura anon"
  on storage.objects for select
  to anon
  using (bucket_id = 'patches');

-- Escritura solo con service_role (tu script de subida / panel admin).
-- (service_role salta RLS, no hace falta policy de insert para la app.)

-- 5) Ejemplo de fila (descomenta tras subir el archivo al bucket)
-- insert into public.patches (id, name, file_path, file_ext, version, status, sort_order)
-- values ('holo-flash', 'Holo Armas FLASH', 'holo-flash.dm', 'dm', 1, 'active', 1)
-- on conflict (id) do update set
--   file_path = excluded.file_path, file_ext = excluded.file_ext,
--   version = public.patches.version + 1, status = excluded.status;
