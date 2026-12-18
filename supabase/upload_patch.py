# -*- coding: utf-8 -*-
"""
Sube un parche (.dm / .3105) a Supabase y lo publica en el catalogo.

Uso (desde tu PC, con la SERVICE ROLE key — nunca la pongas en la app):
    set SUPABASE_URL=https://tu-proyecto.supabase.co
    set SUPABASE_SERVICE_KEY=eyJ...
    python upload_patch.py M-HoloArmasFLASH.dm --name "Holo Armas FLASH"
    python upload_patch.py mi_parche.3105 --name "Mi parche" --status maintenance
    python upload_patch.py mi_parche.dm --name "Mi parche" --hide

El parche queda en el bucket publico "patches" y la app lo descarga sola
en el proximo arranque (o al volver al primer plano). version sube sola
en cada subida con el mismo --id (o por defecto el nombre del archivo).
Solo usa la libreria estandar de Python.
"""

import json
import mimetypes
import os
import sys
import urllib.request
import uuid


def req(method, url, key, data=None, ctype=None, extra=None):
    r = urllib.request.Request(url, data=data, method=method)
    r.add_header('apikey', key)
    r.add_header('Authorization', 'Bearer ' + key)
    if ctype:
        r.add_header('Content-Type', ctype)
    if extra:
        for k, v in extra.items():
            r.add_header(k, v)
    with urllib.request.urlopen(r) as resp:
        cuerpo = resp.read().decode('utf-8', 'replace')
        return json.loads(cuerpo) if cuerpo.strip() else {}


def main(argv):
    if len(argv) < 1:
        print(__doc__)
        return 1
    archivo = argv[0]
    nombre = None
    status = 'active'
    sort_order = 0
    pid = None
    i = 1
    while i < len(argv):
        a = argv[i]
        if a == '--name' and i + 1 < len(argv):
            nombre = argv[i + 1]; i += 2; continue
        if a == '--id' and i + 1 < len(argv):
            pid = argv[i + 1]; i += 2; continue
        if a == '--status' and i + 1 < len(argv):
            status = argv[i + 1]; i += 2; continue
        if a == '--hide':
            status = 'hidden'; i += 1; continue
        if a == '--maintenance':
            status = 'maintenance'; i += 1; continue
        if a == '--sort' and i + 1 < len(argv):
            sort_order = int(argv[i + 1]); i += 2; continue
        i += 1

    url_base = os.environ.get('SUPABASE_URL', '').rstrip('/')
    service = os.environ.get('SUPABASE_SERVICE_KEY', '')
    if not url_base or not service:
        print('Faltan SUPABASE_URL / SUPABASE_SERVICE_KEY en el entorno.')
        print('Supabase > Project Settings > API: URL y service_role key.')
        return 1
    if not os.path.isfile(archivo):
        print('No existe el archivo:', archivo)
        return 1

    ext = os.path.splitext(archivo)[1].lstrip('.').lower() or 'dm'
    file_path = os.path.basename(archivo)
    if not nombre:
        nombre = os.path.splitext(file_path)[0]
    if not pid:
        pid = os.path.splitext(file_path)[0].lower().replace(' ', '-')

    datos = open(archivo, 'rb').read()
    ctype = mimetypes.guess_type(file_path)[0] or 'application/octet-stream'
    print('Subiendo %s (%d bytes) al bucket patches/%s ...' % (file_path, len(datos), file_path))
    req('POST', '%s/storage/v1/object/patches/%s' % (url_base, file_path), service,
        data=datos, ctype=ctype, extra={'x-upsert': 'true'})

    # Version actual para incrementarla
    version = 1
    try:
        actuales = req('GET', '%s/rest/v1/patches?id=eq.%s&select=version' % (url_base, pid), service)
        if actuales:
            version = int(actuales[0].get('version', 0)) + 1
    except Exception:
        pass

    fila = {
        'id': pid, 'name': nombre, 'file_path': file_path, 'file_ext': ext,
        'version': version, 'status': status, 'sort_order': sort_order,
    }
    print('Publicando en catalogo: id=%s version=%d status=%s' % (pid, version, status))
    req('POST', '%s/rest/v1/patches' % url_base, service,
        data=json.dumps(fila).encode('utf-8'), ctype='application/json',
        extra={'Prefer': 'resolution=merge-duplicates,return=minimal'})

    print('OK. Ruta en el bucket: patches/%s (privado: solo se descarga con la anon key de la app)' % file_path)
    print('La app lo descarga sola en el proximo arranque (si version subio y no esta activado).')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
