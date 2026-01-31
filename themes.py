class Theme:
    def __init__(self, **kwargs):
        self.name = kwargs.get('name')
        self.emoji = kwargs.get('emoji')
        self.now_playing = kwargs.get('now_playing')
        self.settings = kwargs.get('settings')
        self.favorites = kwargs.get('favorites')
        self.added_fav = kwargs.get('added_fav')
        self.back_btn = kwargs.get('back_btn')
        self.like_btn = kwargs.get('like_btn')
        self.liked_btn = kwargs.get('liked_btn')
        self.separator = kwargs.get('separator')

THEMES = {
    'classic': Theme(
        name='Classic',
        emoji='🎨',
        now_playing='🎧 𝗡𝗢𝗪 𝗣𝗟𝗔𝗬𝗜𝗡𝗚',
        settings='⚙ 𝗦𝗘𝗧𝗧𝗜𝗡𝗚𝗦',
        favorites='❤️ 𝗠𝗬 𝗙𝗔𝗩𝗢𝗥𝗜𝗧𝗘𝗦',
        added_fav='✅ 𝗔𝗗𝗗𝗘𝗗 𝗧𝗢 𝗙𝗔𝗩𝗢𝗥𝗜𝗧𝗘𝗦',
        back_btn='🔙 Back',
        like_btn='❤️ Like',
        liked_btn='💖 Liked',
        separator='━━━━━━━━━━━━'
    ),
    'dark': Theme(
        name='Dark',
        emoji='🌙',
        now_playing='🌙 Now Playing',
        settings='⚙ Settings',
        favorites='🖤 My Favorites',
        added_fav='✔ Added to Favorites',
        back_btn='🔙 Back',
        like_btn='🖤 Like',
        liked_btn='🤍 Liked',
        separator='────────────'
    ),
    'neon': Theme(
        name='Neon',
        emoji='⚡',
        now_playing='⚡ 𝗡𝗢𝗪 𝗣𝗟𝗔𝗬𝗜𝗡𝗚 ⚡',
        settings='⚡ 𝗦𝗘𝗧𝗧𝗜𝗡𝗚𝗦 ⚡',
        favorites='⚡ 𝗙𝗔𝗩𝗢𝗥𝗜𝗧𝗘𝗦 ⚡',
        added_fav='⚡ 𝗔𝗗𝗗𝗘𝗗 ⚡',
        back_btn='⬅️ Back',
        like_btn='⚡ Like',
        liked_btn='🔥 Liked',
        separator='═⚡══⚡══⚡═'
    ),
    'gold': Theme(
        name='Gold (VIP)',
        emoji='👑',
        now_playing='👑 𝗡𝗢𝗪 𝗣𝗟𝗔𝗬𝗜𝗡𝗚 👑',
        settings='🔱 𝗦𝗘𝗧𝗧𝗜𝗡𝗚𝗦 🔱',
        favorites='🔱 𝗠𝗬 𝗟𝗨𝗫𝗨𝗥𝗬 𝗟𝗜𝗦𝗧 🔱',
        added_fav='🏆 𝗔𝗗𝗗𝗘𝗗 𝗧𝗢 𝗩𝗜𝗣 𝗟𝗜𝗦𝗧',
        back_btn='⚜ Back',
        like_btn='🔱 Like',
        liked_btn='💎 Liked',
        separator='⚜════════════⚜'
    )
}

class ThemeManager:
    @staticmethod
    def get_theme(theme_name):
        return THEMES.get(theme_name, THEMES['classic'])
