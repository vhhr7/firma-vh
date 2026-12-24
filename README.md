# Firma VH

App web para firmar PDF con tu firma electrónica de Ecuador (`.p12`), desde la computadora o el celular.
Subes el documento, la app te sugiere dónde va la firma, revisas y firmas.

La hice para mí y la comparto como contribución pública: puedes instalarla, estudiarla y adaptarla.

> **Proyecto personal, no oficial.** No tiene relación con FirmaEC, el MINTEL ni ninguna entidad de certificación.
> La estampa imita el formato de FirmaEC, pero lo que da validez es tu certificado. Antes de usarla en un trámite,
> firma un PDF de prueba y valídalo en [FirmaEC](https://www.firmadigital.gob.ec).

| Subir | Revisar la sugerencia | Listo |
|---|---|---|
| ![Pantalla para subir un PDF](docs/subir.png) | ![Firma sugerida sobre el nombre](docs/sugerencia.png) | ![Documento firmado](docs/firmado.png) |

*Capturas con una persona, un documento y un certificado ficticios.*

## Qué hace

- Busca en el PDF tu nombre, tu cédula, "Atentamente", "Firma" o la línea de firma, y propone el lugar.
- Puedes mover el recuadro, cambiar su tamaño o pedir otra sugerencia.
- Firma en formato PAdES, con estampa visible o sin ella.
- Tu certificado se queda en la máquina donde la instalas.

Es para **una sola persona**: guarda un certificado y tiene un usuario. No la uses para guardar firmas de otras personas.

## Qué necesitas

- Tu certificado de firma electrónica en archivo `.p12` o `.pfx`, y su contraseña.
- [Docker Desktop](https://www.docker.com/products/docker-desktop/) (Windows o Mac) o Docker con Compose (Linux).
- Conexión a internet: el visor de PDF del navegador se carga desde jsDelivr. Tu documento no se envía ahí.

## Instalar en tu computadora

1. Descarga el código: botón **Code → Download ZIP** y descomprímelo, o con git:

   ```sh
   git clone https://github.com/vhhr7/firma-vh.git
   ```

2. Abre una terminal dentro de la carpeta y crea tu archivo de configuración:

   ```sh
   cp .env.example .env
   ```

3. Construye la app y genera tu clave de cifrado:

   ```sh
   docker compose build
   docker compose run --rm firma-vh python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
   ```

4. Abre `.env` con un editor de texto. Pega esa clave en `FIRMA_SECRET_KEY` y elige `FIRMA_USER` y `FIRMA_PASSWORD`.
   Si quieres que encuentre tu firma por nombre o cédula, completa también esos datos.

5. Enciéndela:

   ```sh
   docker compose up -d
   ```

6. Entra a <http://localhost:8145>, inicia sesión y sube tu `.p12` con su contraseña. Solo se hace una vez.

En Safari la sesión no se guarda sin HTTPS: usa Chrome o Firefox, o pon `FIRMA_COOKIE_SECURE=false` en `.env` y repite el paso 5.

## Usarla desde el celular o en un servidor

Sigue los mismos pasos en el servidor y pon delante un proxy con HTTPS. Sin HTTPS no podrás iniciar sesión desde otro dispositivo.
Ejemplo con [Caddy](https://caddyserver.com) en la misma máquina, que obtiene el certificado web solo:

```
firma.tudominio.com {
    reverse_proxy 127.0.0.1:8145
}
```

Si el proxy está en otra máquina o en un contenedor, cambia `FIRMA_BIND` a la IP del servidor en tu red.
No abras el puerto 8145 a internet. Lo más prudente es entrar solo por una VPN, y siempre con una contraseña larga y única.

## Seguridad

- `data/` contiene tu `.p12` y su contraseña cifrada; `.env` contiene la clave que la descifra.
  **Quien tenga ambos puede firmar por ti.** No los compartas ni los subas a ningún lado.
- Guarda aparte una copia de tu `.p12` y de su contraseña.
- La sesión dura 30 días. En un equipo compartido, usa **Salir**.
- `.gitignore` es una lista blanca: cada archivo nuevo se autoriza a mano, para no publicar un certificado por error.

## Actualizar o quitar

```sh
git pull && docker compose up -d --build   # actualizar (si la instalaste con git)
docker compose down                        # apagar; tu certificado sigue en data/
```

## Código

- `app/main.py`: servidor, sesión y rutas
- `app/signer.py`: certificado, estampa y firma
- `app/smart_place.py`: sugiere dónde ubicar la firma, con reglas de texto (no usa IA)
- `app/static/`: interfaz web

## Licencia

[AGPL-3.0](LICENSE). Si ofreces una versión modificada como servicio en red, debes
ofrecer también su código a quienes la usan. Se entrega sin garantía.
