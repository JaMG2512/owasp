// Vulnerable version
app.get('/profile/:userId', (req, res) => {
    User.findById(req.params.userId, (err, user) => {
        if (err) return res.status(500).send(err);
        res.json(user);
    });
});

// Secure version
app.get('/profile/:userId', requireLogin, async (req, res) => {
    try {
        const requestedUserId = req.params.userId;
        const loggedInUserId = req.user.id;

        if (requestedUserId !== loggedInUserId && req.user.role !== 'admin') {
            return res.status(403).json({ error: 'Forbidden' });
        }

        const user = await User.findById(requestedUserId).select('-password -ssn');
        if (!user) {
            return res.status(404).json({ error: 'User not found' });
        }

        res.json(user);
    } catch (error) {
        res.status(500).json({ error: 'Server error' });
    }
});
