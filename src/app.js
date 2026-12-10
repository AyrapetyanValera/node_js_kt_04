const express = require('express');
const helmet = require('helmet');
const cookieParser = require('cookie-parser');

const authRouter = require('./routes/auth');
const usersRouter = require('./routes/users');
const postsRouter = require('./routes/posts');
const adminRouter = require('./routes/admin');
const errorHandler = require('./middleware/errorHandler');

const app = express();

// Безопасные HTTP-заголовки (включая X-Frame-Options и X-Content-Type-Options)
app.use(
  helmet({
    frameguard: { action: 'deny' },
    noSniff: true,
  })
);

// Ограничение размера тела запроса до 10kb
app.use(express.json({ limit: '10kb' }));
app.use(cookieParser());

// Маршруты
app.use('/auth', authRouter);
app.use('/api/users', usersRouter);
app.use('/api/posts', postsRouter);
app.use('/admin', adminRouter);

// Обработка 404
app.use((req, res) => {
  res.status(404).json({ message: 'Маршрут не найден' });
});

// Централизованный обработчик ошибок
app.use(errorHandler);

module.exports = app;
