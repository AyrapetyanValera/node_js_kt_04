const { config } = require('../config');

function errorHandler(err, req, res, next) {
  if (err.type === 'entity.too.large') {
    return res.status(413).json({
      message: 'Размер тела запроса превышает допустимый лимит в 10kb',
    });
  }

  if (err.code === 'P2002') {
    return res.status(409).json({
      message: 'Конфликт уникальных данных: запись уже существует',
      ...(config.nodeEnv !== 'production' ? { meta: err.meta } : {}),
    });
  }

  if (err.code === 'P2025') {
    return res.status(404).json({
      message: 'Запись не найдена',
    });
  }

  const statusCode = err.status || 500;
  res.status(statusCode).json({
    message: err.message || 'Внутренняя ошибка сервера',
    ...(config.nodeEnv !== 'production' ? { stack: err.stack } : {}),
  });
}

module.exports = errorHandler;
