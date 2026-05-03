// Vulnerable version
app.get('/user', (req, res) => {
    db.collection('users').findOne({ username: req.query.username }, (err, user) => {
        if (err) throw err;
        res.json(user);
    });
});

// Secure version
app.get('/user', requireLogin, async (req, res) => {
    try {
        const username = String(req.query.username || '');

        if (!/^[a-zA-Z0-9_]{3,30}$/.test(username)) {
            return res.status(400).json({ error: 'Invalid username' });
        }

        const user = await db.collection('users').findOne(
            { username: username },
            { projection: { password: 0, resetToken: 0 } }
        );

        if (!user) {
            return res.status(404).json({ error: 'User not found' });
        }

        res.json(user);
    } catch (error) {
        res.status(500).json({ error: 'Server error' });
    }
});
