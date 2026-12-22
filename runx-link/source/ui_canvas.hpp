/* Канва: поверхность рисования и фигуры со сглаживанием.
   Ничего не знает о платформе: на консоли пиксели принадлежат кадру, на компьютере тот же код
   рисует превью экранов. Сглаживание делается через расстояние до края: покрытие пикселя равно
   0,5 минус расстояние, поэтому край всегда шириной в один пиксель.

   Copyright (c) 2026 RunX Network contributors

   This program is free software; you can redistribute it and/or modify it
   under the terms and conditions of the GNU General Public License,
   version 2, as published by the Free Software Foundation.

   This program is distributed in the hope that it will be useful, but WITHOUT
   ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
   FITNESS FOR A PARTICULAR PURPOSE.  See the GNU General Public License for
   more details.

   You should have received a copy of the GNU General Public License
   along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */
#pragma once
#include <algorithm>
#include <cmath>
#include <cstddef>
#include <cstdint>

namespace runx::ui {

    /* Цвет в порядке байтов RGBA_8888, как его ждёт кадр консоли. */
    struct Color {
        std::uint8_t r, g, b, a;
    };

    constexpr Color Rgba(std::uint8_t r, std::uint8_t g, std::uint8_t b, std::uint8_t a = 255) noexcept {
        return Color{r, g, b, a};
    }

    class Canvas {
        public:
            /* stride задаётся в пикселях. */
            Canvas(std::uint32_t *pixels, int width, int height, int stride) noexcept
                : m_pixels(pixels), m_width(width), m_height(height), m_stride(stride) {}

            int Width() const noexcept { return m_width; }
            int Height() const noexcept { return m_height; }

            void Clear(Color color) noexcept {
                const std::uint32_t packed = Pack(color);
                for (int y = 0; y < m_height; y++) {
                    for (int x = 0; x < m_width; x++) {
                        m_pixels[static_cast<size_t>(y) * static_cast<size_t>(m_stride) + static_cast<size_t>(x)] = packed;
                    }
                }
            }

            void FillRect(float x, float y, float w, float h, Color color) {
                Paint(x, y, x + w, y + h, color, [x, y, w, h](float px, float py) {
                    const float dx = std::max(std::max(x - px, px - (x + w)), 0.0f);
                    const float dy = std::max(std::max(y - py, py - (y + h)), 0.0f);
                    return std::sqrt(dx * dx + dy * dy);
                });
            }

            /* Прямоугольник со скруглёнными углами. Радиус ограничивается половиной меньшей стороны. */
            void FillRoundRect(float x, float y, float w, float h, float radius, Color color) {
                const float r = std::clamp(radius, 0.0f, std::min(w, h) * 0.5f);
                Paint(x, y, x + w, y + h, color, [x, y, w, h, r](float px, float py) {
                    const float cx = std::clamp(px, x + r, x + w - r);
                    const float cy = std::clamp(py, y + r, y + h - r);
                    const float dx = px - cx;
                    const float dy = py - cy;
                    return std::sqrt(dx * dx + dy * dy) - r;
                });
            }

            /* Контур скруглённого прямоугольника толщиной thickness, идущий по краю фигуры. */
            void StrokeRoundRect(float x, float y, float w, float h, float radius, float thickness, Color color) {
                const float r = std::clamp(radius, 0.0f, std::min(w, h) * 0.5f);
                const float half = thickness * 0.5f;
                Paint(x - thickness, y - thickness, x + w + thickness, y + h + thickness, color, [x, y, w, h, r, half](float px, float py) {
                    const float cx = std::clamp(px, x + r, x + w - r);
                    const float cy = std::clamp(py, y + r, y + h - r);
                    const float dx = px - cx;
                    const float dy = py - cy;
                    return std::fabs(std::sqrt(dx * dx + dy * dy) - r) - half;
                });
            }

            void FillCircle(float cx, float cy, float radius, Color color) {
                Paint(cx - radius - 1.0f, cy - radius - 1.0f, cx + radius + 1.0f, cy + radius + 1.0f, color,
                      [cx, cy, radius](float px, float py) {
                          const float dx = px - cx;
                          const float dy = py - cy;
                          return std::sqrt(dx * dx + dy * dy) - radius;
                      });
            }

            /* Мягкое пятно света: яркость спадает от центра к краю квадратно. */
            void FillGlow(float cx, float cy, float radius, Color color) {
                if (color.a == 0) {
                    return;
                }
                const int left   = std::max(0, static_cast<int>(cx - radius));
                const int top    = std::max(0, static_cast<int>(cy - radius));
                const int right  = std::min(m_width - 1, static_cast<int>(cx + radius));
                const int bottom = std::min(m_height - 1, static_cast<int>(cy + radius));
                const float strength = static_cast<float>(color.a) / 255.0f;
                for (int y = top; y <= bottom; y++) {
                    for (int x = left; x <= right; x++) {
                        const float dx = (static_cast<float>(x) + 0.5f - cx) / radius;
                        const float dy = (static_cast<float>(y) + 0.5f - cy) / radius;
                        const float falloff = 1.0f - (dx * dx + dy * dy);
                        if (falloff > 0.0f) {
                            Blend(x, y, color, falloff * falloff * strength);
                        }
                    }
                }
            }

            /* Контур круга толщиной thickness, идущий по окружности радиуса radius. */
            void StrokeCircle(float cx, float cy, float radius, float thickness, Color color) {
                const float half = thickness * 0.5f;
                Paint(cx - radius - thickness, cy - radius - thickness, cx + radius + thickness, cy + radius + thickness, color,
                      [cx, cy, radius, half](float px, float py) {
                          const float dx = px - cx;
                          const float dy = py - cy;
                          return std::fabs(std::sqrt(dx * dx + dy * dy) - radius) - half;
                      });
            }

            /* Дуга окружности со скруглёнными концами. Углы в градусах, отсчёт от направления вправо,
               по часовой стрелке, потому что ось Y направлена вниз. */
            void StrokeArc(float cx, float cy, float radius, float thickness, float start_degrees, float sweep_degrees, Color color) {
                const float half     = thickness * 0.5f;
                const float start    = start_degrees * kDegreesToRadians;
                const float sweep    = sweep_degrees * kDegreesToRadians;
                const float ax       = cx + radius * std::cos(start);
                const float ay       = cy + radius * std::sin(start);
                const float bx       = cx + radius * std::cos(start + sweep);
                const float by       = cy + radius * std::sin(start + sweep);
                const bool clockwise = sweep >= 0.0f;

                Paint(cx - radius - thickness, cy - radius - thickness, cx + radius + thickness, cy + radius + thickness, color,
                      [cx, cy, radius, half, start, sweep, clockwise, ax, ay, bx, by](float px, float py) {
                          const float dx = px - cx;
                          const float dy = py - cy;
                          const float ring = std::fabs(std::sqrt(dx * dx + dy * dy) - radius) - half;
                          float angle = std::atan2(dy, dx) - start;
                          /* Угол приводится к промежутку дуги: для дуги по часовой стрелке в [0, sweep],
                             против часовой в [sweep, 0]. */
                          while (angle < -kTwoPi) {
                              angle += kTwoPi;
                          }
                          while (angle > kTwoPi) {
                              angle -= kTwoPi;
                          }
                          const float full = std::fabs(sweep);
                          float turn = clockwise ? angle : -angle;
                          turn = std::fmod(turn + kTwoPi, kTwoPi);
                          if (turn <= full) {
                              return ring;
                          }
                          const float dax = px - ax;
                          const float day = py - ay;
                          const float dbx = px - bx;
                          const float dby = py - by;
                          return std::min(std::sqrt(dax * dax + day * day), std::sqrt(dbx * dbx + dby * dby)) - half;
                      });
            }

            /* Отрезок со скруглёнными концами. */
            void StrokeLine(float x0, float y0, float x1, float y1, float thickness, Color color) {
                const float half = thickness * 0.5f;
                Paint(std::min(x0, x1) - thickness, std::min(y0, y1) - thickness,
                      std::max(x0, x1) + thickness, std::max(y0, y1) + thickness, color,
                      [x0, y0, x1, y1, half](float px, float py) {
                          const float vx = x1 - x0;
                          const float vy = y1 - y0;
                          const float length_squared = vx * vx + vy * vy;
                          float t = length_squared > 0.0f ? ((px - x0) * vx + (py - y0) * vy) / length_squared : 0.0f;
                          t = std::clamp(t, 0.0f, 1.0f);
                          const float dx = px - (x0 + vx * t);
                          const float dy = py - (y0 + vy * t);
                          return std::sqrt(dx * dx + dy * dy) - half;
                      });
            }

            /* Смешивает цвет с пикселем. Вызывается шрифтом для каждого покрытого пикселя глифа. */
            void Blend(int x, int y, Color color, float coverage) {
                if (x < 0 || y < 0 || x >= m_width || y >= m_height || coverage <= 0.0f) {
                    return;
                }
                const float alpha = std::clamp(coverage * (static_cast<float>(color.a) / 255.0f), 0.0f, 1.0f);
                if (alpha <= 0.0f) {
                    return;
                }
                std::uint32_t &pixel = m_pixels[static_cast<size_t>(y) * static_cast<size_t>(m_stride) + static_cast<size_t>(x)];
                const std::uint32_t dst = pixel;
                const float inverse = 1.0f - alpha;
                const float r = color.r * alpha + static_cast<float>(dst & 0xFFu) * inverse;
                const float g = color.g * alpha + static_cast<float>((dst >> 8) & 0xFFu) * inverse;
                const float b = color.b * alpha + static_cast<float>((dst >> 16) & 0xFFu) * inverse;
                pixel = 0xFF000000u | (static_cast<std::uint32_t>(b + 0.5f) << 16)
                    | (static_cast<std::uint32_t>(g + 0.5f) << 8) | static_cast<std::uint32_t>(r + 0.5f);
            }

        private:
            static constexpr float kPi             = 3.14159265f;
            static constexpr float kTwoPi          = 6.2831853f;
            static constexpr float kDegreesToRadians = kPi / 180.0f;

            static constexpr std::uint32_t Pack(Color color) noexcept {
                return (static_cast<std::uint32_t>(color.a) << 24) | (static_cast<std::uint32_t>(color.b) << 16)
                    | (static_cast<std::uint32_t>(color.g) << 8) | static_cast<std::uint32_t>(color.r);
            }

            /* Закрашивает пиксели в заданных границах там, где функция расстояния даёт значение
               меньше половины пикселя. Отрицательное расстояние означает внутренность фигуры. */
            template <typename Distance>
            void Paint(float x0, float y0, float x1, float y1, Color color, Distance distance) {
                if (color.a == 0) {
                    return;
                }
                const int left   = std::max(0, static_cast<int>(std::floor(x0)));
                const int top    = std::max(0, static_cast<int>(std::floor(y0)));
                const int right  = std::min(m_width - 1, static_cast<int>(std::ceil(x1)));
                const int bottom = std::min(m_height - 1, static_cast<int>(std::ceil(y1)));
                for (int y = top; y <= bottom; y++) {
                    for (int x = left; x <= right; x++) {
                        const float d = distance(static_cast<float>(x) + 0.5f, static_cast<float>(y) + 0.5f);
                        if (d < 0.5f) {
                            Blend(x, y, color, std::min(1.0f, 0.5f - d));
                        }
                    }
                }
            }

            std::uint32_t *m_pixels;
            int m_width;
            int m_height;
            int m_stride;
    };

}
