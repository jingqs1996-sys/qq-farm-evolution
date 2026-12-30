function requireCurrentUser(req, res) {
  const currentUser = req.currentUser;
  if (!currentUser) {
    res.status(401).json({ ok: false, error: "未登录" });
    return null;
  }
  return currentUser;
}

function registerAdminCurrentUserRoutes({
  app,
  requireAdminToken,
  requireAdminRole,
  userStore,
  store,
}) {
  app.get("/api/user/me", requireAdminToken, (req, res) => {
    try {
      const currentUser = requireCurrentUser(req, res);
      if (!currentUser) return;

      const fresh = userStore.getUser(currentUser.username) || currentUser;
      res.json({
        ok: true,
        data: {
          username: fresh.username,
          role: fresh.role,
          card: fresh.card,
          accountLimit: fresh.accountLimit || userStore.DEFAULT_ACCOUNT_LIMIT || 5,
          expiresAt: fresh.expiresAt ?? null,
          isPermanent: fresh.isPermanent !== false,
          remainingText: fresh.remainingText || "永久",
          createdAt: fresh.createdAt || null,
        },
      });
    } catch (error) {
      res.status(500).json({ ok: false, error: error.message });
    }
  });

  app.post(
    "/api/user/wxlogin-config",
    requireAdminToken,
    requireAdminRole,
    (req, res) => {
      try {
        const currentUser = requireCurrentUser(req, res);
        if (!currentUser) return;

        const config = store.setGlobalWxConfig(req.body || {});
        res.json({ ok: true, config });
      } catch (error) {
        res.status(500).json({ ok: false, error: error.message });
      }
    },
  );

  app.get("/api/user/wxlogin-config", requireAdminToken, (req, res) => {
    try {
      const currentUser = requireCurrentUser(req, res);
      if (!currentUser) return;

      const config = store.getGlobalWxConfig();
      res.json({
        ok: true,
        config: {
          enabled: config.enabled !== false,
          autoAddAccount: config.autoAddAccount !== false,
          userIsolation: config.userIsolation !== false,
        },
      });
    } catch (error) {
      res.status(500).json({ ok: false, error: error.message });
    }
  });

  app.post("/api/user/device-protocol", requireAdminToken, (req, res) => {
    try {
      const currentUser = requireCurrentUser(req, res);
      if (!currentUser) return;

      const config = store.setUserDeviceProtocol(
        req.body || {},
        currentUser.username,
      );
      res.json({ ok: true, config });
    } catch (error) {
      res.status(500).json({ ok: false, error: error.message });
    }
  });

  app.get("/api/user/device-protocol", requireAdminToken, (req, res) => {
    try {
      const currentUser = requireCurrentUser(req, res);
      if (!currentUser) return;

      res.json({
        ok: true,
        config: store.getUserDeviceProtocol(currentUser.username),
      });
    } catch (error) {
      res.status(500).json({ ok: false, error: error.message });
    }
  });
}

module.exports = { registerAdminCurrentUserRoutes };
