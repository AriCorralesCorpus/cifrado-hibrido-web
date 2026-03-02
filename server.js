// LIBRERÍAS

    const express = require('express');     // Express - Framework para crear el servidor web (API REST)

    const crypto = require('crypto');     // Crypto - Módulo nativo de Node.js para cifrado y descifrado

    const cors = require('cors');     // CORS - Permite que el frontend (index.html) pueda comunicarse con el servidor

// CONFIGURACIÓN BÁSICA DEL SERVIDOR

// Crear instancia del servidor Express
const app = express();

// Puerto donde correrá el servidor
const PORT = 3000;

// Permite recibir datos en formato JSON (necesario para el POST)
app.use(express.json());

// Permite solicitudes desde el navegador (evita bloqueo por seguridad)
app.use(cors());

// GENERACIÓN DE LLAVES RSA

// Aquí generamos automáticamente un par de llaves:
//  publicKey  - se envía al cliente para cifrar
//  privateKey - se queda en el servidor para descifrar

const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
  modulusLength: 2048,  // Nivel de seguridad (2048 bits es estándar seguro)

  publicKeyEncoding: {
    type: 'spki',   // Formato compatible con Web Crypto API del navegador
    format: 'pem'   // Se exporta en formato PEM (texto)
  },

  privateKeyEncoding: {
    type: 'pkcs8',  // Formato estándar de clave privada
    format: 'pem'
  }
});

console.log("Llaves RSA generadas correctamente");

// RUTA RAÍZ

// Esta ruta solo muestra un mensaje si entras a:
// http://localhost:3000
// Sirve para evitar el error "Cannot GET /"

app.get('/', (req, res) => {
  res.send('Servidor de Cifrado Híbrido funcionando');
});

// ENDPOINT PARA ENVIAR LA LLAVE PÚBLICA
// Cuando el cliente haga GET a:
// http://localhost:3000/api/public-key
// El servidor enviará la llave pública RSA

app.get('/api/public-key', (req, res) => {
  res.json({ publicKey });
});

// ENDPOINT PARA RECIBIR MENSAJE CIFRADO

// Aquí es donde ocurre la magia del cifrado híbrido

app.post('/api/secure-message', (req, res) => {
  try {

    // Extraemos los datos que envía el frontend:
    // encryptedMessage → mensaje cifrado con AES
    // encryptedKey → clave AES cifrada con RSA
    // iv → vector de inicialización (AES)
    const { encryptedMessage, encryptedKey, iv } = req.body;

    console.log("Paquete cifrado recibido");

// PASO 1: DESCIFRAR LA CLAVE AES CON RSA PRIVADA
    // Aquí usamos la llave privada del servidor
    // Solo el servidor puede hacer esto
    // Un atacante NO puede porque no tiene la privateKey

    const decryptedAESKey = crypto.privateDecrypt(
      {
        key: privateKey,
        padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
        oaepHash: 'sha256' // Debe coincidir con el frontend
      },
      Buffer.from(encryptedKey, 'base64') // Convertimos base64 a binario
    );

// PASO 2: DESCIFRAR EL MENSAJE CON AES
    // Creamos el descifrador usando:
    // - algoritmo AES-256-CBC
    // - clave AES ya descifrada
    // - IV enviado por el cliente

    const decipher = crypto.createDecipheriv(
      'aes-256-cbc',
      decryptedAESKey,
      Buffer.from(iv, 'base64')
    );

    // Desciframos el contenido
    let decrypted = decipher.update(
      Buffer.from(encryptedMessage, 'base64')
    );

    // Finalizamos el descifrado
    decrypted = Buffer.concat([decrypted, decipher.final()]);

// MENSAJE ORIGINAL RECUPERADO

    console.log("Mensaje descifrado correctamente:");
    console.log("-", decrypted.toString());

    // Enviamos respuesta al cliente
    res.json({ success: true, message: "Mensaje descifrado correctamente" });

  } catch (error) {

    // Si algo falla (clave incorrecta, formato incorrecto, etc.)
    console.error("Error al descifrar:", error);

    res.status(500).json({ success: false, error: "Error al descifrar" });
  }
});

// Servidor
app.listen(PORT, () => {
  console.log(`Servidor corriendo en http://localhost:${PORT}`);
});