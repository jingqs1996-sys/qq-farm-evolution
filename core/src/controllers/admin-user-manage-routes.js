'use strict';

// 后台用户管理（仅 admin）：注册用户列表、时长增减、代添加/删除农场账号。
// 日常账号列表仍只显示 admin 自己的号；这里是唯一能看到全部注册用户账号状态的入口。
function registerAdminUserManageRoutes({
  app,
  requireAdminToken,
  requireAdminRole,
  userStore,
  provider,
  store,
  addOrUpdateAccount,
  deleteAccount,
  invalidateAdminSessions,
}) {
  const guard = [requireAdminToken, requireAdminRole];

  function accountStatusView(account) {
    return {
      id: String(account.id),
      name: account.name || account.nick || '',
      nick: account.nick || '',
      platform: account.platform || 'qq',
      platformText: account.platform === 'wx' ? '微信' : 'QQ',
      qq: account.qq || account.uin || '',
      uin: account.uin || '',
      wxid: account.wxid || '',
      running: account.running === true,
      connected: account.connected === true,
      online: account.connected === true,
      onlineText: account.connected ? '在线' : '掉线',
      autoLogin: account.autoLogin !== false,
      createdAt: account.createdAt || null,
    };
  }

  function usersView() {
    const accounts = provider?.getAccounts?.()?.accounts || store.getAccounts().accounts || [];
    return userStore.getAllUsers().map((user) => {
      const mine = accounts.filter(a => a.username === user.username);
      return {
        ...user,
        accountUsed: mine.length,
        accounts: mine.map(accountStatusView),
      };
    });
  }

  function stopUserAccounts(username) {
    const accounts = store.getAccounts().accounts.filter(a => a.username === username);
    for (const account of accounts) {
      try {
        if (typeof provider?.holdAccountOffline === 'function') provider.holdAccountOffline(account.id);
        else provider?.stopAccount?.(account.id);
      } catch {}
    }
    return accounts.length;
  }

  app.get('/api/admin/users', ...guard, (req, res) => {
    res.json({ ok: true, data: { users: usersView() } });
  });

  app.post('/api/admin/users/:username/duration', ...guard, (req, res) => {
    const username = String(req.params.username || '');
    const { days, permanent } = req.body || {};
    const result = userStore.adjustUserDuration(username, permanent === true ? null : days);
    if (!result.ok) return res.status(400).json(result);
    if (result.user.expired) {
      stopUserAccounts(username);
      invalidateAdminSessions?.(session => session.username === username);
    }
    return res.json({ ok: true, data: { user: result.user, users: usersView() } });
  });

  app.post('/api/admin/users/:username/account-limit', ...guard, (req, res) => {
    const result = userStore.setUserAccountLimit(String(req.params.username || ''), req.body?.accountLimit);
    if (!result.ok) return res.status(400).json(result);
    return res.json({ ok: true, data: { user: result.user, users: usersView() } });
  });

  // 管理员代添加账号：手动填 Code 方式，账号归属到目标用户（受其额度限制）。
  app.post('/api/admin/users/:username/accounts', ...guard, async (req, res) => {
    const username = String(req.params.username || '');
    const target = userStore.getUser(username);
    if (!target) return res.status(404).json({ ok: false, error: '用户不存在' });
    if (target.expired) return res.status(403).json({ ok: false, error: '该用户已到期，不能添加账号' });
    const body = req.body && typeof req.body === 'object' ? req.body : {};
    const code = String(body.code || '').trim();
    if (!code) return res.status(400).json({ ok: false, error: '请填写登录 Code' });
    const platform = body.platform === 'wx' ? 'wx' : 'qq';
    const used = store.getAccounts().accounts.filter(a => a.username === username).length;
    if (target.role === 'user' && used >= target.accountLimit) {
      return res.status(403).json({ ok: false, error: `该用户账号额度已满（${used}/${target.accountLimit}）` });
    }
    const saved = addOrUpdateAccount({
      name: String(body.name || '').trim() || undefined,
      code,
      platform,
      loginType: 'manual',
      uin: String(body.uin || body.qq || ''),
      qq: String(body.qq || body.uin || ''),
      username,
    });
    const created = saved.accounts.at(-1);
    if (created && typeof provider?.startAccount === 'function') {
      Promise.resolve(provider.startAccount(created.id)).catch(() => {});
    }
    return res.json({ ok: true, data: { account: created ? accountStatusView(created) : null, users: usersView() } });
  });

  // 管理员删除某用户的农场账号。
  app.delete('/api/admin/users/:username/accounts/:id', ...guard, async (req, res) => {
    const username = String(req.params.username || '');
    const id = String(req.params.id || '');
    const account = store.getAccounts().accounts.find(a => String(a.id) === id);
    if (!account || account.username !== username) {
      return res.status(404).json({ ok: false, error: '账号不存在或不属于该用户' });
    }
    try { await provider?.stopAccount?.(id); } catch {}
    deleteAccount(id);
    provider?.addAccountLog?.('delete', `管理员删除账号: ${account.name || id}`, id, account.name || '');
    return res.json({ ok: true, data: { users: usersView() } });
  });

  return { stopUserAccounts, usersView };
}

module.exports = { registerAdminUserManageRoutes };
