# Mail Checker (Gmail / Hotmail)

Validador asíncrono para listas de correos con enfoque en Gmail y Hotmail/Outlook.

## Qué valida
- Sintaxis del email.
- Dominio permitido según proveedor elegido (gmail/hotmail/all).
- DNS MX del dominio.
- Verificación SMTP `RCPT TO` para estimar si la cuenta existe.

> Importante: no hace login real (no pide contraseña). Se verifica por respuesta SMTP del servidor remoto.

## Instalación
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Uso rápido
Archivo `emails.txt` con 1 correo por línea.

### Menú interactivo para elegir proveedor
```bash
python3 mail_checker.py emails.txt --interactive
```

### Elegir proveedor por parámetro
```bash
python3 mail_checker.py emails.txt --provider gmail --output results.json --format json
python3 mail_checker.py emails.txt --provider hotmail --output results.csv --format csv
```

## Parámetros útiles
- `--provider gmail|hotmail|all`
- `--interactive` (muestra menú)
- `--rate-per-minute` (default 1000)
- `--concurrency` (default 80)
- `--dns-timeout` y `--smtp-timeout`

## Notas técnicas
- Algunos proveedores limitan o bloquean `RCPT TO` para anti-abuso.
- Si eso pasa, verás `smtp_status=unknown` o `reason=smtp_inconclusive`.
