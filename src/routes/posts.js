const express = require('express');
const Joi = require('joi');
const { prisma } = require('../config');
const validate = require('../middleware/validate');
const { authenticate, authorizeRoles } = require('../middleware/auth');

const router = express.Router();

const createPostSchema = Joi.object({
  title: Joi.string().min(1).max(200).required(),
  content: Joi.string().allow('', null).optional(),
  published: Joi.boolean().default(false),
  tags: Joi.array().items(Joi.string().trim().min(1)).default([]),
});

const updatePostSchema = Joi.object({
  title: Joi.string().min(1).max(200),
  content: Joi.string().allow('', null),
  published: Joi.boolean(),
  tags: Joi.array().items(Joi.string().trim().min(1)),
}).min(1);

// GET /api/posts — доступно USER, MODERATOR, ADMIN
router.get('/', authenticate, authorizeRoles('USER', 'MODERATOR', 'ADMIN'), async (req, res, next) => {
  try {
    const { search, published, authorId } = req.query;
    const page = Math.max(1, parseInt(req.query.page, 10) || 1);
    const limit = Math.max(1, parseInt(req.query.limit, 10) || 10);
    const skip = (page - 1) * limit;

    const where = {};

    if (search && String(search).trim() !== '') {
      where.title = { contains: String(search).trim() };
    }

    if (published !== undefined && published !== '') {
      if (published === 'true' || published === '1') where.published = true;
      if (published === 'false' || published === '0') where.published = false;
    }

    if (authorId !== undefined && authorId !== '') {
      const parsedId = Number(authorId);
      if (!Number.isNaN(parsedId)) where.authorId = parsedId;
    }

    const [posts, total] = await Promise.all([
      prisma.post.findMany({
        where,
        skip,
        take: limit,
        orderBy: { createdAt: 'desc' },
        include: {
          author: { select: { id: true, email: true, name: true, role: true } },
          tags: true,
        },
      }),
      prisma.post.count({ where }),
    ]);

    res.json({
      data: posts,
      meta: {
        total,
        page,
        limit,
        pages: Math.ceil(total / limit),
      },
    });
  } catch (err) {
    next(err);
  }
});

// GET /api/posts/:id
router.get('/:id', authenticate, async (req, res, next) => {
  try {
    const id = Number(req.params.id);
    if (!Number.isInteger(id) || id <= 0) {
      return res.status(400).json({ message: 'Некорректный ID поста' });
    }

    const post = await prisma.post.findUnique({
      where: { id },
      include: {
        author: { select: { id: true, email: true, name: true, role: true } },
        tags: true,
      },
    });

    if (!post) {
      return res.status(404).json({ message: 'Пост не найден' });
    }

    res.json(post);
  } catch (err) {
    next(err);
  }
});

// POST /api/posts — доступно USER, MODERATOR, ADMIN
router.post(
  '/',
  authenticate,
  authorizeRoles('USER', 'MODERATOR', 'ADMIN'),
  validate(createPostSchema),
  async (req, res, next) => {
    try {
      const { title, content, published, tags } = req.body;
      const uniqueTags = [...new Set(tags.map((t) => t.trim()))];

      const newPost = await prisma.post.create({
        data: {
          title,
          content: content ?? null,
          published,
          authorId: req.user.id,
          tags: {
            connectOrCreate: uniqueTags.map((tagName) => ({
              where: { name: tagName },
              create: { name: tagName },
            })),
          },
        },
        include: {
          author: { select: { id: true, email: true, name: true, role: true } },
          tags: true,
        },
      });

      res.status(201).json(newPost);
    } catch (err) {
      next(err);
    }
  }
);

// PATCH /api/posts/:id — USER только свои, MODERATOR и ADMIN любые
router.patch(
  '/:id',
  authenticate,
  authorizeRoles('USER', 'MODERATOR', 'ADMIN'),
  validate(updatePostSchema),
  async (req, res, next) => {
    try {
      const id = Number(req.params.id);
      if (!Number.isInteger(id) || id <= 0) {
        return res.status(400).json({ message: 'Некорректный ID поста' });
      }

      const existingPost = await prisma.post.findUnique({ where: { id } });
      if (!existingPost) {
        return res.status(404).json({ message: 'Пост не найден' });
      }

      if (req.user.role === 'USER' && existingPost.authorId !== req.user.id) {
        return res.status(403).json({ message: 'Вы можете редактировать только свои посты' });
      }

      const { title, content, published, tags } = req.body;
      const dataToUpdate = {};
      if (title !== undefined) dataToUpdate.title = title;
      if (content !== undefined) dataToUpdate.content = content;
      if (published !== undefined) dataToUpdate.published = published;

      if (tags !== undefined) {
        const uniqueTags = [...new Set(tags.map((t) => t.trim()))];
        dataToUpdate.tags = {
          set: [],
          connectOrCreate: uniqueTags.map((tagName) => ({
            where: { name: tagName },
            create: { name: tagName },
          })),
        };
      }

      const updatedPost = await prisma.post.update({
        where: { id },
        data: dataToUpdate,
        include: {
          author: { select: { id: true, email: true, name: true, role: true } },
          tags: true,
        },
      });

      res.json(updatedPost);
    } catch (err) {
      next(err);
    }
  }
);

// DELETE /api/posts/:id — USER только свои, MODERATOR и ADMIN любые
router.delete(
  '/:id',
  authenticate,
  authorizeRoles('USER', 'MODERATOR', 'ADMIN'),
  async (req, res, next) => {
    try {
      const id = Number(req.params.id);
      if (!Number.isInteger(id) || id <= 0) {
        return res.status(400).json({ message: 'Некорректный ID поста' });
      }

      const existingPost = await prisma.post.findUnique({ where: { id } });
      if (!existingPost) {
        return res.status(404).json({ message: 'Пост не найден' });
      }

      if (req.user.role === 'USER' && existingPost.authorId !== req.user.id) {
        return res.status(403).json({ message: 'Вы можете удалять только свои посты' });
      }

      const deletedPost = await prisma.post.delete({ where: { id } });
      res.json({ message: 'Пост успешно удалён', post: deletedPost });
    } catch (err) {
      next(err);
    }
  }
);

module.exports = router;
