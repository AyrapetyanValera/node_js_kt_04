const request = require('supertest');
const app = require('../src/app');
const { prisma } = require('../src/config');
const { generateTokens, verifyAccessToken } = require('../src/utils/jwt');

beforeAll(async () => {
  await prisma.$connect();
  await prisma.post.deleteMany();
  await prisma.tag.deleteMany();
  await prisma.user.deleteMany();
});

afterAll(async () => {
  await prisma.post.deleteMany();
  await prisma.tag.deleteMany();
  await prisma.user.deleteMany();
  await prisma.$disconnect();
});

describe('Unit-тесты утилит JWT', () => {
  test('1. generateTokens и verifyAccessToken корректно создают и расшифровывают токен', () => {
    const payload = { id: 99, email: 'unit@test.com', role: 'USER' };
    const { accessToken, refreshToken } = generateTokens(payload);

    expect(typeof accessToken).toBe('string');
    expect(typeof refreshToken).toBe('string');

    const decoded = verifyAccessToken(accessToken);
    expect(decoded.id).toBe(payload.id);
    expect(decoded.email).toBe(payload.email);
    expect(decoded.role).toBe(payload.role);
  });
});

describe('Интеграционные тесты Auth, RBAC и Security', () => {
  let user1Token;
  let user2Token;
  let adminToken;
  let user1Id;
  let user1PostId;

  test('2. Регистрация: успешное создание пользователя (201)', async () => {
    const res = await request(app).post('/auth/register').send({
      email: 'alice@example.com',
      name: 'Alice',
      password: 'Password123',
      role: 'USER',
    });

    expect(res.statusCode).toBe(201);
    expect(res.body.email).toBe('alice@example.com');
    expect(res.body.password).toBeUndefined();
    user1Id = res.body.id;
  });

  test('3. Регистрация: ошибка при дублирующемся email (409)', async () => {
    const res = await request(app).post('/auth/register').send({
      email: 'alice@example.com',
      name: 'Alice Clone',
      password: 'Password123',
    });

    expect(res.statusCode).toBe(409);
  });

  test('4. Логин: успешная авторизация и выдача токенов + httpOnly cookie (200)', async () => {
    const res = await request(app).post('/auth/login').send({
      email: 'alice@example.com',
      password: 'Password123',
    });

    expect(res.statusCode).toBe(200);
    expect(res.body.accessToken).toBeDefined();
    expect(res.headers['set-cookie']).toBeDefined();
    expect(res.headers['set-cookie'][0]).toMatch(/refreshToken=.*HttpOnly/i);
    user1Token = res.body.accessToken;
  });

  test('5. Логин: ошибка при неверном пароле (401)', async () => {
    const res = await request(app).post('/auth/login').send({
      email: 'alice@example.com',
      password: 'WrongPassword!',
    });

    expect(res.statusCode).toBe(401);
  });

  test('6. Защищённый маршрут /auth/me без токена возвращает 401', async () => {
    const res = await request(app).get('/auth/me');
    expect(res.statusCode).toBe(401);
  });

  test('7. Защищённый маршрут /auth/me с валидным токеном возвращает профиль (200)', async () => {
    const res = await request(app)
      .get('/auth/me')
      .set('Authorization', `Bearer ${user1Token}`);

    expect(res.statusCode).toBe(200);
    expect(res.body.email).toBe('alice@example.com');
    expect(res.headers['x-content-type-options']).toBe('nosniff');
    expect(res.headers['x-frame-options']).toBe('DENY');
  });

  test('8. RBAC: чужой пользователь получает 403 при попытке удалить чужой пост', async () => {
    // Создаем пост от имени Alice (user1)
    const createPostRes = await request(app)
      .post('/api/posts')
      .set('Authorization', `Bearer ${user1Token}`)
      .send({
        title: 'Пост Алисы',
        content: 'Секретный текст',
        published: true,
        tags: ['security'],
      });

    expect(createPostRes.statusCode).toBe(201);
    user1PostId = createPostRes.body.id;

    // Регистрируем и логиним второго пользователя Bob (user2)
    await request(app).post('/auth/register').send({
      email: 'bob@example.com',
      name: 'Bob',
      password: 'Password123',
      role: 'USER',
    });
    const bobLogin = await request(app).post('/auth/login').send({
      email: 'bob@example.com',
      password: 'Password123',
    });
    user2Token = bobLogin.body.accessToken;

    // Bob пытается удалить пост Алисы -> 403
    const deleteByOtherRes = await request(app)
      .delete(`/api/posts/${user1PostId}`)
      .set('Authorization', `Bearer ${user2Token}`);

    expect(deleteByOtherRes.statusCode).toBe(403);
  });

  test('9. RBAC: владелец успешно удаляет свой пост (200)', async () => {
    const deleteByOwnerRes = await request(app)
      .delete(`/api/posts/${user1PostId}`)
      .set('Authorization', `Bearer ${user1Token}`);

    expect(deleteByOwnerRes.statusCode).toBe(200);
  });

  test('10. RBAC: только ADMIN может менять роль через PATCH /admin/users/:id/role', async () => {
    // Обычный пользователь получает 403
    const forbiddenRes = await request(app)
      .patch(`/admin/users/${user1Id}/role`)
      .set('Authorization', `Bearer ${user2Token}`)
      .send({ role: 'MODERATOR' });

    expect(forbiddenRes.statusCode).toBe(403);

    // Регистрируем администратора
    await request(app).post('/auth/register').send({
      email: 'admin@example.com',
      name: 'SuperAdmin',
      password: 'AdminPassword123',
      role: 'ADMIN',
    });
    const adminLogin = await request(app).post('/auth/login').send({
      email: 'admin@example.com',
      password: 'AdminPassword123',
    });
    adminToken = adminLogin.body.accessToken;

    // Администратор успешно меняет роль
    const successRes = await request(app)
      .patch(`/admin/users/${user1Id}/role`)
      .set('Authorization', `Bearer ${adminToken}`)
      .send({ role: 'MODERATOR' });

    expect(successRes.statusCode).toBe(200);
    expect(successRes.body.role).toBe('MODERATOR');
  });
});
