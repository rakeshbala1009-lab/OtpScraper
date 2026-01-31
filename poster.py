from PIL import Image, ImageDraw, ImageFont, ImageFilter
import requests
from io import BytesIO
import os

class PosterGenerator:
    def __init__(self):
        # Colors
        self.bg_color = (18, 18, 18)
        self.accent_color = (255, 99, 99) # Salmon/Red
        self.text_color = (255, 255, 255)
        self.dim_text_color = (160, 160, 160)

        # Dimensions
        self.width = 1280
        self.height = 720

        # Fonts (searching for available bold fonts)
        font_paths = [
            "/usr/share/fonts/truetype/freefont/FreeSansBold.ttf",
            "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf",
            "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
            "arialbd.ttf" # Windows fallback
        ]

        font_path = None
        for path in font_paths:
            if os.path.exists(path):
                font_path = path
                break

        try:
            if font_path:
                self.font_title = ImageFont.truetype(font_path, 55)
                self.font_label = ImageFont.truetype(font_path, 35)
                self.font_value = ImageFont.truetype(font_path, 35)
                self.font_capsule = ImageFont.truetype(font_path, 30)
                self.font_time = ImageFont.truetype(font_path, 25)
            else:
                self.font_title = ImageFont.load_default()
                self.font_label = ImageFont.load_default()
                self.font_value = ImageFont.load_default()
                self.font_capsule = ImageFont.load_default()
                self.font_time = ImageFont.load_default()
        except:
            self.font_title = ImageFont.load_default()
            self.font_label = ImageFont.load_default()
            self.font_value = ImageFont.load_default()
            self.font_capsule = ImageFont.load_default()
            self.font_time = ImageFont.load_default()

    def create_poster(self, title, duration, views, current_time, album_art_url, output_path="poster.png"):
        # Create background
        img = Image.new('RGB', (self.width, self.height), color=self.bg_color)
        draw = ImageDraw.Draw(img)

        # Load and process album art
        try:
            if album_art_url and album_art_url.startswith('http'):
                response = requests.get(album_art_url, timeout=5)
                album_art = Image.open(BytesIO(response.content))
            else:
                album_art = Image.new('RGB', (400, 400), color=(40, 40, 40))
        except Exception as e:
            print(f"Error loading album art: {e}")
            album_art = Image.new('RGB', (400, 400), color=(40, 40, 40))

        album_art = album_art.resize((450, 450))

        # Create rounded mask for album art
        mask = Image.new('L', (450, 450), 0)
        mask_draw = ImageDraw.Draw(mask)
        mask_draw.rounded_rectangle((0, 0, 450, 450), radius=60, fill=255)

        # Album art container with border
        border_size = 12
        container_size = 450 + border_size * 2
        container = Image.new('RGBA', (container_size, container_size), (0, 0, 0, 0))
        c_draw = ImageDraw.Draw(container)
        c_draw.rounded_rectangle((0, 0, container_size, container_size), radius=70, outline=self.accent_color, width=border_size)

        # Paste elements
        img.paste(container, (100, 120), container)
        img.paste(album_art, (100 + border_size, 120 + border_size), mask)

        # "NOW PLAYING" Capsule
        capsule_x = 650
        capsule_y = 220
        capsule_w = 260
        capsule_h = 55
        draw.rounded_rectangle((capsule_x, capsule_y, capsule_x + capsule_w, capsule_y + capsule_h), radius=27, fill=self.accent_color)
        draw.text((capsule_x + 35, capsule_y + 10), "NOW PLAYING", font=self.font_capsule, fill=(0,0,0))

        # Title Line (Underline like in the image)
        draw.text((650, 310), title[:30] + ('...' if len(title) > 30 else ''), font=self.font_title, fill=self.text_color)
        draw.line((650, 385, 1200, 385), fill=self.accent_color, width=3)

        # Info
        draw.text((650, 420), "Duration:", font=self.font_label, fill=self.text_color)
        draw.text((850, 420), duration, font=self.font_value, fill=self.accent_color)

        draw.text((650, 490), "Views:", font=self.font_label, fill=self.text_color)
        draw.text((850, 490), views, font=self.font_value, fill=self.accent_color)

        # Progress Bar
        bar_x = 650
        bar_y = 580
        bar_w = 550
        bar_h = 8
        draw.rounded_rectangle((bar_x, bar_y, bar_x + bar_w, bar_y + bar_h), radius=4, fill=(70, 70, 70))

        # Progress calculation
        try:
            cur_sec = self._to_seconds(current_time)
            total_sec = self._to_seconds(duration)
            progress = cur_sec / total_sec if total_sec > 0 else 0
            progress = min(max(progress, 0), 1)
        except:
            progress = 0

        draw.rounded_rectangle((bar_x, bar_y, bar_x + int(bar_w * progress), bar_y + bar_h), radius=4, fill=self.accent_color)

        # Progress handle
        handle_x = bar_x + int(bar_w * progress)
        draw.ellipse((handle_x - 10, bar_y - 6, handle_x + 10, bar_y + 14), fill=self.text_color)

        # Time stamps
        draw.text((bar_x, bar_y + 30), current_time, font=self.font_time, fill=self.dim_text_color)
        draw.text((bar_x + bar_w - 60, bar_y + 30), duration, font=self.font_time, fill=self.dim_text_color)

        img.save(output_path)
        return output_path

    def _to_seconds(self, time_str):
        try:
            parts = time_str.split(':')
            if len(parts) == 2:
                return int(parts[0]) * 60 + int(parts[1])
            elif len(parts) == 3:
                return int(parts[0]) * 3600 + int(parts[1]) * 60 + int(parts[2])
        except:
            pass
        return 0
