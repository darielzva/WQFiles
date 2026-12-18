# Parches por defecto + Supabase (WQFiles / DM Files)

La app trae parches precargados y además se sincroniza con Supabase:

- **Por defecto (sin red):** los archivos de la carpeta `DefaultPatches/` del
  repo se copian dentro de la app (`build.sh`) y se importan una sola vez al
  primer arranque. Para agregar/quitar parches por defecto, pon/quita archivos
  `.dm` o `.3105` en esa carpeta (si cambias el contenido, sube la clave
  `DMDefaultPatchesSeededV1` a `V2` en `WQPatch3105.m`).
- **Desde Supabase:** la app lee el catálogo `patches` y descarga los archivos
  del bucket **privado** `patches` usando su anon key (sin ella no hay descarga;
  la anon key solo permite leer — la `service_role` nunca va en la app). `status`: `active` (usable),
  `maintenance` (visible pero no activable), `hidden`/borrado (se elimina del
  teléfono). `app_config.maintenance = true` muestra la pantalla de
  mantenimiento que bloquea la app.

## Puesta en marcha (una sola vez)

1. Crea un proyecto en [supabase.com](https://supabase.com).
2. En **SQL Editor**, ejecuta todo el contenido de `setup.sql`.
3. En **Project Settings → API** copia:
   - `Project URL` → ponla en el `Info.plist` de la app como
     `DMSupabaseURL` (o en las constantes `DM_SUPABASE_URL` de `WQPatch3105.m`).
   - `anon public` → `DMSupabaseAnonKey` en el Info.plist
     (o `DM_SUPABASE_ANON` en el código). **Nunca** pongas la `service_role`
     en la app.
4. Recompila la app.

## Subir un parche nuevo

Desde tu PC (con la **service_role** key solo en tu terminal):

```bat
set SUPABASE_URL=https://tu-proyecto.supabase.co
set SUPABASE_SERVICE_KEY=eyJ...
python supabase\upload_patch.py M-HoloArmasFLASH.dm --name "Holo Armas FLASH"
python supabase\upload_patch.py mi_parche.3105 --name "Mi parche" --status maintenance
python supabase\upload_patch.py mi_parche.dm --hide
```

Cada subida con el mismo `--id` incrementa `version`, y la app vuelve a
descargar el parche en los teléfonos (si no está activado en ese momento).

Sin script también puedes hacerlo a mano: sube el archivo en
**Storage → patches** y crea/edita su fila en la tabla **patches**.
