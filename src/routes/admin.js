const express = require('express');
const Joi = require('joi');
const { prisma } = require('../config');
const validate = require('../middleware/validate');
const { authenticate, authorizeRoles } = require('../middleware/auth');

const router = express.Router();

const updateRoleSchema = Joi.object({
  role: Joi.string().valid('USER', 'MODERATOR', 'ADMIN').required(),
});

// PATCH /admin/users/:id/role — доступно только ADMIN
router.patch(
  '/users/:id/role',
  authenticate,
  authorizeRoles('ADMIN'),
  validate(updateRoleSchema),
  async (req, res, next) => {
    try {
      const id = Number(req.params.id);
      if (!Number.isInteger(id) || id <= 0) {
        return res.status(400).json({ message: 'Некорректный ID пользователя' });
      }

      const updatedUser = await prisma.user.update({
        where: { id },
        data: { role: req.body.role },
        select: {
          id: true,
          email: true,
          name: true,
          role: true,
          createdAt: true,
        },
      });

      res.json(updatedUser);
    } catch (err) {
      next(err);
    }
  }
);

module.exports = router;
