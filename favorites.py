import logging
from themes import ThemeManager

logger = logging.getLogger(__name__)

class FavoritesManager:
    def __init__(self, db):
        self.db = db

    def add_to_favorites(self, user_id, song_title, song_url):
        return self.db.add_favorite(user_id, song_title, song_url)

    def remove_from_favorites(self, user_id, song_url):
        self.db.remove_favorite(user_id, song_url)
        return True

    def get_favorites(self, user_id):
        return self.db.get_favorites(user_id)

    def clear_favorites(self, user_id, is_owner):
        return self.db.clear_all_favorites(user_id, is_owner)

    def format_favorites_message(self, user_id, theme_name):
        theme = ThemeManager.get_theme(theme_name)
        favs = self.get_favorites(user_id)

        header = f"{theme.favorites}\n{theme.separator}\n\n"
        if not favs:
            return header + "Empty list. Use /like to add songs! 🎵"

        body = ""
        for i, fav in enumerate(favs, 1):
            body += f"{i}. {fav['song_title']}\n"

        return header + body
