require('dotenv').config();
const express = require('express');
const passport = require('passport');
const GoogleStrategy = require('passport-google-oauth20').Strategy;
const jwt = require('jsonwebtoken');
const cors = require('cors');
const pdnPort = process.env.APP_PORT;

const app = express();
app.use(cors());
app.use(express.json());
app.use(passport.initialize());

// -----------------------
// GOOGLE SSO STRATEGY
// -----------------------
passport.use(new GoogleStrategy(
{
    clientID: process.env.GOOGLE_CLIENT_ID,
    clientSecret: process.env.GOOGLE_CLIENT_SECRET,
    callbackURL: process.env.GOOGLE_CALLBACK_URL
},
async (accessToken, refreshToken, profile, done) => {

    console.log("=== GOOGLE PROFILE ===");
    console.log(profile);

    // FIX: pastikan email tersedia
    if (!profile.emails || !profile.emails.length) {
        console.log("ERROR: Email tidak ditemukan di profile Google");
        return done(null, false);
    }

    const email = profile.emails[0].value;
    const domain = email.split("@")[1];

    console.log("Email:", email);
    console.log("Domain:", domain);
    console.log("Allowed domain:", process.env.ALLOWED_DOMAIN);

    // FIX: validasi domain Google Workspace
    if (process.env.ALLOWED_DOMAIN && domain !== process.env.ALLOWED_DOMAIN) {
        console.log("ERROR: Domain tidak cocok!");
        return done(null, false, { message: "Email tidak diizinkan!" });
    }

    const user = {
        id: profile.id,
        name: profile.displayName,
        email: email,
        photo: profile.photos?.[0]?.value || null,
    };

    return done(null, user);
}));


// ROUTE UTAMA
app.get('/', (req, res) => {
  res.send('Hello World!')
})


// -----------------------
// LOGIN ROUTES
// -----------------------
app.get('/auth/google',
    passport.authenticate('google', {
        scope: ['profile', 'email']
    })
);

app.get('/auth/google/callback',
    passport.authenticate('google', { session: false, failureRedirect: '/login-failed' }),
    (req, res) => {

        console.log("=== LOGIN BERHASIL ===");

        const token = jwt.sign(
            {
                id: req.user.id,
                email: req.user.email,
                name: req.user.name
            },
            process.env.JWT_SECRET,
            { expiresIn: '2h' }
        );

        res.json({
            message: "Login berhasil",
            token: token,
            user: req.user
        });
    }
);

app.get("/login-failed", (req, res) => {
    console.log("=== LOGIN FAILED ===");
    res.json({ success: false, message: "Google SSO gagal! Cek log server." });
});


// -----------------------
// JWT MIDDLEWARE
// -----------------------
function verifyJWT(req, res, next) {
    const authHeader = req.headers['authorization'];

    if (!authHeader) return res.status(401).json({ message: "Token tidak ditemukan" });

    const token = authHeader.split(" ")[1];

    if (!token) return res.status(401).json({ message: "Token invalid" });

    jwt.verify(token, process.env.JWT_SECRET, (err, decoded) => {
        if (err) return res.status(403).json({ message: "Token tidak valid" });

        req.user = decoded;
        next();
    });
}


// -----------------------
// PROTECTED API
// -----------------------
app.get('/profile', verifyJWT, (req, res) => {
    res.json({
        message: "Anda berhasil mengakses data protected",
        user: req.user
    });
});


// -----------------------
app.listen(pdnPort, () => {
    console.log(`Server running at http://localhost:${pdnPort}`);
});
