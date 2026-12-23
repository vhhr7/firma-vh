# Firma VH

App web personal (FastAPI + pyHanko) para firmar PDF con PAdES y estampa estilo FirmaEC.

- `app/main.py`: servidor, sesión y rutas
- `app/signer.py`: certificado, estampa y firma
- `app/smart_place.py`: sugiere dónde ubicar la firma
- `app/static/`: interfaz web

## Ejecutar

```sh
cp .env.example .env   # completar los valores
docker build -t local/firma-vh:1.0 .
docker run -d --name firma-vh --env-file .env -p 8145:8000 -v "$PWD/data:/data" local/firma-vh:1.0
```

La cookie de sesión es `secure`: usar detrás de HTTPS.

## Seguridad

El certificado `.p12`, su contraseña cifrada (`data/`) y el `.env` no están en este
repositorio y no deben subirse nunca. Respaldarlos aparte.
`.gitignore` es una lista blanca: cada archivo nuevo se autoriza a mano.

## Licencia

[AGPL-3.0](LICENSE). Si ofreces una versión modificada como servicio en red, debes
ofrecer también su código a quienes la usan.
