import os
import logging
import time
from telegram import InlineKeyboardButton, InlineKeyboardMarkup, Update, ParseMode
from telegram.ext import Updater, CommandHandler, CallbackQueryHandler, CallbackContext
from dotenv import load_dotenv

from database import Database
from themes import ThemeManager
from favorites import FavoritesManager
from poster import PosterGenerator

load_dotenv()

# Logger
logging.basicConfig(format='%(asctime)s - %(name)s - %(levelname)s - %(message)s', level=logging.INFO)
logger = logging.getLogger(__name__)

# Constants
OWNER_ID = int(os.getenv("OWNER_ID", "0"))

# Initialize components
db = Database()
fav_manager = FavoritesManager(db)
poster_gen = PosterGenerator()

# Mock current song for simulation
current_songs = {} # user_id -> song_info
user_last_action = {} # user_id -> timestamp

def is_spamming(user_id):
    now = time.time()
    last_time = user_last_action.get(user_id, 0)
    if now - last_time < 0.5: # 0.5 seconds rate limit
        return True
    user_last_action[user_id] = now
    return False

def get_user_theme(user_id):
    return db.get_user_theme(user_id)

def start(update: Update, context: CallbackContext):
    user_id = update.effective_user.id
    if is_spamming(user_id): return

    theme_name = get_user_theme(user_id)
    theme = ThemeManager.get_theme(theme_name)

    update.message.reply_text(
        f"{theme.emoji} **WELCOME TO MUSIC BOT**\n\n"
        f"Use /play to see the Now Playing panel\n"
        f"Use /settings to change your theme\n"
        f"Use /fav to see your favorites\n"
        f"Use /like or /unlike to manage current song",
        parse_mode=ParseMode.MARKDOWN
    )

def settings(update: Update, context: CallbackContext):
    user_id = update.effective_user.id
    if is_spamming(user_id): return

    theme_name = get_user_theme(user_id)
    theme = ThemeManager.get_theme(theme_name)

    keyboard = [
        [
            InlineKeyboardButton("🎨 Classic", callback_data="set_theme_classic"),
            InlineKeyboardButton("🌙 Dark", callback_data="set_theme_dark")
        ],
        [
            InlineKeyboardButton("⚡ Neon", callback_data="set_theme_neon"),
            InlineKeyboardButton("👑 Gold", callback_data="set_theme_gold")
        ],
        [InlineKeyboardButton(theme.back_btn, callback_data="back_to_main")]
    ]
    reply_markup = InlineKeyboardMarkup(keyboard)

    update.message.reply_text(
        f"{theme.settings}\n{theme.separator}\n\nSelect your preferred theme:",
        reply_markup=reply_markup
    )

def favorites_cmd(update: Update, context: CallbackContext):
    user_id = update.effective_user.id
    if is_spamming(user_id): return

    theme_name = get_user_theme(user_id)
    theme = ThemeManager.get_theme(theme_name)

    msg = fav_manager.format_favorites_message(user_id, theme_name)

    favs = fav_manager.get_favorites(user_id)
    keyboard = []
    for i, fav in enumerate(favs):
        keyboard.append([
            InlineKeyboardButton(f"▶️ {fav['song_title']}", callback_data=f"play_fav_{i}"),
            InlineKeyboardButton("🗑", callback_data=f"unfav_{i}")
        ])

    reply_markup = InlineKeyboardMarkup(keyboard) if keyboard else None
    update.message.reply_text(msg, reply_markup=reply_markup)

def like_cmd(update: Update, context: CallbackContext):
    user_id = update.effective_user.id
    if is_spamming(user_id): return

    theme_name = get_user_theme(user_id)
    theme = ThemeManager.get_theme(theme_name)

    song = current_songs.get(user_id)
    if not song:
        update.message.reply_text("❌ No music is currently playing. Use /play first!")
        return

    success = fav_manager.add_to_favorites(user_id, song['title'], song['url'])
    if success:
        update.message.reply_text(theme.added_fav)
    else:
        update.message.reply_text("ℹ️ Song is already in your favorites.")

def unlike_cmd(update: Update, context: CallbackContext):
    user_id = update.effective_user.id
    if is_spamming(user_id): return

    song = current_songs.get(user_id)
    if not song:
        update.message.reply_text("❌ No music is currently playing.")
        return

    fav_manager.remove_from_favorites(user_id, song['url'])
    update.message.reply_text("❌ Removed from favorites.")

def clearfav_cmd(update: Update, context: CallbackContext):
    user_id = update.effective_user.id
    is_owner = (user_id == OWNER_ID)

    if fav_manager.clear_favorites(user_id, is_owner):
        update.message.reply_text("✅ All favorites cleared (Owner only).")
    else:
        update.message.reply_text("❌ Permission denied. Only owner can clear all favorites.")

def play_sim(update: Update, context: CallbackContext):
    user_id = update.effective_user.id
    if is_spamming(user_id): return

    theme_name = get_user_theme(user_id)
    theme = ThemeManager.get_theme(theme_name)

    song_info = {
        'title': "Awesome Beats #1",
        'duration': "3:45",
        'views': "5.5M views",
        'url': "https://music.example.com/track1",
        'art': "https://picsum.photos/450/450?random=1"
    }
    current_songs[user_id] = song_info

    send_now_playing(update.message.reply_photo if update.message else update.callback_query.message.reply_photo, user_id, song_info, theme)

def send_now_playing(reply_func, user_id, song_info, theme):
    poster_path = f"poster_{user_id}.png"
    poster_gen.create_poster(
        song_info['title'], song_info['duration'], song_info['views'], "1:15", song_info['art'], poster_path
    )

    keyboard = [
        [
            InlineKeyboardButton("⏮", callback_data="prev"),
            InlineKeyboardButton("⏯", callback_data="pause"),
            InlineKeyboardButton("⏭", callback_data="next")
        ],
        [
            InlineKeyboardButton(theme.like_btn, callback_data="like_current"),
            InlineKeyboardButton("📻 Playlist", callback_data="playlist")
        ]
    ]
    reply_markup = InlineKeyboardMarkup(keyboard)

    with open(poster_path, 'rb') as photo:
        reply_func(
            photo=photo,
            caption=f"{theme.now_playing}\n{theme.separator}\n\nTitle: {song_info['title']}",
            reply_markup=reply_markup
        )
    if os.path.exists(poster_path):
        os.remove(poster_path)

def button_handler(update: Update, context: CallbackContext):
    query = update.callback_query
    user_id = query.from_user.id
    if is_spamming(user_id):
        query.answer("Slow down!")
        return

    data = query.data

    if data.startswith("set_theme_"):
        new_theme = data.replace("set_theme_", "")
        db.set_user_theme(user_id, new_theme)
        theme = ThemeManager.get_theme(new_theme)
        query.answer(f"Theme changed to {theme.name}")
        query.edit_message_text(f"✅ Theme updated to **{theme.name}**!", parse_mode=ParseMode.MARKDOWN)

    elif data == "like_current":
        theme_name = get_user_theme(user_id)
        theme = ThemeManager.get_theme(theme_name)
        song = current_songs.get(user_id)
        if song:
            success = fav_manager.add_to_favorites(user_id, song['title'], song['url'])
            if success:
                query.answer(theme.added_fav)
            else:
                query.answer("Already in favorites")
        else:
            query.answer("No song playing")

    elif data.startswith("play_fav_"):
        idx = int(data.replace("play_fav_", ""))
        favs = fav_manager.get_favorites(user_id)
        if 0 <= idx < len(favs):
            fav = favs[idx]
            song_info = {
                'title': fav['song_title'],
                'duration': "N/A",
                'views': "Favorite",
                'url': fav['song_url'],
                'art': None
            }
            current_songs[user_id] = song_info
            theme_name = get_user_theme(user_id)
            theme = ThemeManager.get_theme(theme_name)
            query.answer(f"Playing: {fav['song_title']}")
            send_now_playing(query.message.reply_photo, user_id, song_info, theme)
        else:
            query.answer("Song not found")

    elif data.startswith("unfav_"):
        idx = int(data.replace("unfav_", ""))
        favs = fav_manager.get_favorites(user_id)
        if 0 <= idx < len(favs):
            fav = favs[idx]
            fav_manager.remove_from_favorites(user_id, fav['song_url'])
            query.answer("Removed from favorites")
            # Refresh favorites list
            theme_name = get_user_theme(user_id)
            msg = fav_manager.format_favorites_message(user_id, theme_name)
            new_favs = fav_manager.get_favorites(user_id)
            keyboard = []
            for i, f in enumerate(new_favs):
                keyboard.append([
                    InlineKeyboardButton(f"▶️ {f['song_title']}", callback_data=f"play_fav_{i}"),
                    InlineKeyboardButton("🗑", callback_data=f"unfav_{i}")
                ])
            reply_markup = InlineKeyboardMarkup(keyboard) if keyboard else None
            query.edit_message_text(msg, reply_markup=reply_markup)
        else:
            query.answer("Song not found")

    elif data == "back_to_main":
        query.answer()
        query.edit_message_text("Main Menu. Use /start or /play")

    else:
        query.answer("Feature coming soon!")

def main():
    token = os.getenv("TELEGRAM_BOT_TOKEN", "MOCK_TOKEN")
    updater = Updater(token)
    dp = updater.dispatcher

    dp.add_handler(CommandHandler("start", start))
    dp.add_handler(CommandHandler("settings", settings))
    dp.add_handler(CommandHandler("fav", favorites_cmd))
    dp.add_handler(CommandHandler("like", like_cmd))
    dp.add_handler(CommandHandler("unlike", unlike_cmd))
    dp.add_handler(CommandHandler("play", play_sim))
    dp.add_handler(CommandHandler("clearfav", clearfav_cmd))
    dp.add_handler(CallbackQueryHandler(button_handler))

    logger.info("Bot logic initialized.")

if __name__ == "__main__":
    main()
