const express = require('express');
const path = require('path');
const db = require('./db');
const bcrypt = require('bcryptjs');
const session = require('express-session');

const app = express();

// Middleware
app.use(express.urlencoded({ extended: true }));
app.use(express.json());
app.use(express.static(path.join(__dirname, '../frontend')));

// Configuración de sesión
app.use(session({
    secret: 'secreto_seguro_2024',
    resave: false,
    saveUninitialized: false,
    cookie: {
        secure: false, // Cambiar a true si usas HTTPS
        httpOnly: true,
        maxAge: 1000 * 60 * 60 // 1 hora
    }
}));

/* ======================
   Página principal
====================== */
app.get('/', (req, res) => {
    res.sendFile(path.join(__dirname, '../frontend/login.html'));
});

/* ======================
   Middleware de autenticación
====================== */
function requireLogin(req, res, next) {
    if (req.session && req.session.usuario) {
        next();
    } else {
        res.redirect('/?mensaje=Debe iniciar sesión');
    }
}

/* ======================
   REGISTRO SEGURO (con actualización si existe)
====================== */
app.post('/register', async (req, res) => {

    const { nombre, correo, password } = req.body;

    if (!nombre || !correo || !password) {
        return res.send("Todos los campos son obligatorios");
    }

    try {
        const hashedPassword = await bcrypt.hash(password, 10);

        // Primero verificar si el usuario ya existe
        const checkSql = "SELECT id_estudiante FROM estudiante WHERE correo = ?";

        db.query(checkSql, [correo], async (err, result) => {
            if (err) {
                console.error('Error en consulta:', err);
                return res.send("Error en el servidor");
            }

            if (result.length > 0) {
                // El usuario existe, actualizar contraseña
                const updateSql = "UPDATE estudiante SET nombre = ?, password = ? WHERE correo = ?";
                db.query(updateSql, [nombre, hashedPassword, correo], (err) => {
                    if (err) {
                        console.error('Error al actualizar:', err);
                        return res.send("Error al actualizar usuario");
                    }
                    res.send("Usuario actualizado correctamente <br><a href='/'>Ir al login</a>");
                });
            } else {
                // Nuevo usuario, insertar
                const insertSql = "INSERT INTO estudiante (nombre, correo, password) VALUES (?, ?, ?)";
                db.query(insertSql, [nombre, correo, hashedPassword], (err) => {
                    if (err) {
                        console.error('Error en registro:', err);
                        return res.send("Error: datos inválidos");
                    }
                    res.send("Usuario registrado correctamente <br><a href='/'>Ir al login</a>");
                });
            }
        });

    } catch (error) {
        console.error('Error en servidor:', error);
        res.send("Error en el servidor");
    }
});

/* ======================
   LOGIN SEGURO (compatible con contraseñas viejas y nuevas)
====================== */
app.post('/login', (req, res) => {

    const { correo, password } = req.body;

    console.log('Intento de login:', correo);

    if (!correo || !password) {
        return res.send("Debe completar todos los campos");
    }

    const sql = "SELECT * FROM estudiante WHERE correo = ?";

    db.query(sql, [correo], async (err, result) => {

        if (err) {
            console.error('Error en consulta:', err);
            return res.send("Error en servidor");
        }

        if (result.length === 0) {
            console.log('Usuario no encontrado:', correo);
            return res.send("Usuario no encontrado");
        }

        const usuario = result[0];
        console.log('Usuario encontrado:', usuario.correo, '- Password length:', usuario.password.length);

        let passwordValido = false;

        // Verificar si la contraseña está hasheada (60 caracteres = bcrypt)
        if (usuario.password.length === 60) {
            // Contraseña hasheada con bcrypt
            passwordValido = await bcrypt.compare(password, usuario.password);
        } else {
            // Contraseña en texto plano (usuarios antiguos)
            passwordValido = (password === usuario.password);

            // Si la contraseña es correcta, actualizarla a formato hasheado
            if (passwordValido) {
                const hashedPassword = await bcrypt.hash(password, 10);
                const updateSql = "UPDATE estudiante SET password = ? WHERE correo = ?";
                db.query(updateSql, [hashedPassword, correo], (err) => {
                    if (!err) {
                        console.log('Contraseña actualizada a formato hasheado para:', correo);
                    }
                });
            }
        }

        if (!passwordValido) {
            console.log('Contraseña incorrecta para:', correo);
            return res.send("Contraseña incorrecta");
        }

        // Crear sesión
        req.session.usuario = {
            id: usuario.id_estudiante,
            nombre: usuario.nombre,
            correo: usuario.correo
        };

        console.log('Login exitoso:', usuario.correo);
        res.redirect('/tabla?mensaje=correcto');
    });
});

/* ======================
   LOGOUT
====================== */
app.get('/logout', (req, res) => {
    req.session.destroy((err) => {
        if (err) {
            console.error('Error al cerrar sesión:', err);
        }
        res.redirect('/');
    });
});

/* ======================
   TABLA - Render HTML (ruta original)
====================== */
app.get('/tabla', requireLogin, (req, res) => {

    const sql = `
        SELECT e.nombre, e.correo, c.nombre_curso, n.nota
        FROM estudiante e
        LEFT JOIN nota n ON e.id_estudiante = n.id_estudiante
        LEFT JOIN curso c ON c.id_curso = n.id_curso
    `;

    db.query(sql, (err, result) => {

        if (err) {
            console.error('Error al cargar datos:', err);
            return res.send("Error al cargar datos");
        }

        let html = `
        <html>
        <head>
            <link rel="stylesheet" href="/style.css">
            <title>Tabla de Estudiantes</title>
        </head>
        <body>

        <h2 style="text-align:center; margin-top:30px;">
            Tabla de Estudiantes
        </h2>

        <table>
            <tr>
                <th>Nombre</th>
                <th>Correo</th>
                <th>Curso</th>
                <th>Nota</th>
            </tr>
        `;

        result.forEach(est => {
            html += `
                <tr>
                    <td>${est.nombre}</td>
                    <td>${est.correo}</td>
                    <td>${est.nombre_curso || "Sin curso"}</td>
                    <td>${est.nota || "Sin nota"}</td>
                </tr>
            `;
        });

        html += `
        </table>

        <div style="text-align:center; margin-top:20px;">
            <a href="/logout">Cerrar sesión</a>
        </div>

        </body>
        </html>
        `;

        res.send(html);
    });
});

/* ======================
   TABLA DATOS - Retorna JSON (para tabla.html del frontend)
====================== */
app.get('/tabla-datos', requireLogin, (req, res) => {

    const sql = `
        SELECT e.nombre, e.correo, c.nombre_curso, n.nota
        FROM estudiante e
        LEFT JOIN nota n ON e.id_estudiante = n.id_estudiante
        LEFT JOIN curso c ON c.id_curso = n.id_curso
    `;

    db.query(sql, (err, result) => {

        if (err) {
            console.error('Error al cargar datos:', err);
            return res.status(500).json({ error: "Error al cargar datos" });
        }

        res.json(result);
    });
});

/* ======================
   Verificar sesión activa
====================== */
app.get('/check-session', (req, res) => {
    if (req.session && req.session.usuario) {
        res.json({ authenticated: true, usuario: req.session.usuario });
    } else {
        res.json({ authenticated: false });
    }
});

app.listen(3000, () => {
    console.log("Servidor seguro en http://localhost:3000");
    console.log("Rutas disponibles:");
    console.log("  - POST /login (iniciar sesión)");
    console.log("  - POST /register (registrar usuario)");
    console.log("  - GET  /tabla (ver tabla - requiere login)");
    console.log("  - GET  /tabla-datos (datos JSON - requiere login)");
    console.log("  - GET  /logout (cerrar sesión)");
});
