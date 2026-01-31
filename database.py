import os
import json
import logging
from pymongo import MongoClient
from datetime import datetime

logger = logging.getLogger(__name__)

class Database:
    def __init__(self):
        self.mongo_uri = os.getenv("MONGO_URI")
        self.client = None
        self.db = None
        self.use_json = False
        self.json_file = "database.json"

        if self.mongo_uri:
            try:
                self.client = MongoClient(self.mongo_uri, serverSelectionTimeoutMS=5000)
                self.client.server_info() # Check connection
                self.db = self.client.get_database("music_bot")
                logger.info("Connected to MongoDB")
            except Exception as e:
                logger.error(f"Failed to connect to MongoDB: {e}")
                self.use_json = True
        else:
            self.use_json = True

        if self.use_json:
            logger.info("Using JSON local storage fallback")
            if not os.path.exists(self.json_file):
                with open(self.json_file, 'w') as f:
                    json.dump({"users": {}}, f)

    def _get_json_data(self):
        with open(self.json_file, 'r') as f:
            return json.load(f)

    def _save_json_data(self, data):
        with open(self.json_file, 'w') as f:
            json.dump(data, f, indent=4)

    def get_user_theme(self, user_id):
        user_id = str(user_id)
        if not self.use_json:
            user = self.db.users.find_one({"user_id": user_id})
            return user.get("theme", "classic") if user else "classic"
        else:
            data = self._get_json_data()
            return data["users"].get(user_id, {}).get("theme", "classic")

    def set_user_theme(self, user_id, theme):
        user_id = str(user_id)
        if not self.use_json:
            self.db.users.update_one(
                {"user_id": user_id},
                {"$set": {"theme": theme}},
                upsert=True
            )
        else:
            data = self._get_json_data()
            if user_id not in data["users"]:
                data["users"][user_id] = {"theme": "classic", "favorites": []}
            data["users"][user_id]["theme"] = theme
            self._save_json_data(data)

    def add_favorite(self, user_id, song_title, song_url):
        user_id = str(user_id)
        timestamp = datetime.now().isoformat()
        favorite = {
            "song_title": song_title,
            "song_url": song_url,
            "timestamp": timestamp
        }
        if not self.use_json:
            # Check for duplicates
            existing = self.db.favorites.find_one({
                "user_id": user_id,
                "song_url": song_url
            })
            if not existing:
                self.db.favorites.insert_one({
                    "user_id": user_id,
                    **favorite
                })
                return True
            return False
        else:
            data = self._get_json_data()
            if user_id not in data["users"]:
                data["users"][user_id] = {"theme": "classic", "favorites": []}

            # Check for duplicates
            for fav in data["users"][user_id]["favorites"]:
                if fav["song_url"] == song_url:
                    return False

            data["users"][user_id]["favorites"].append(favorite)
            self._save_json_data(data)
            return True

    def remove_favorite(self, user_id, song_url):
        user_id = str(user_id)
        if not self.use_json:
            self.db.favorites.delete_one({
                "user_id": user_id,
                "song_url": song_url
            })
        else:
            data = self._get_json_data()
            if user_id in data["users"]:
                data["users"][user_id]["favorites"] = [
                    fav for fav in data["users"][user_id]["favorites"]
                    if fav["song_url"] != song_url
                ]
                self._save_json_data(data)

    def get_favorites(self, user_id):
        user_id = str(user_id)
        if not self.use_json:
            return list(self.db.favorites.find({"user_id": user_id}))
        else:
            data = self._get_json_data()
            return data["users"].get(user_id, {}).get("favorites", [])

    def clear_all_favorites(self, user_id, is_owner):
        if not is_owner:
            return False
        if not self.use_json:
            self.db.favorites.delete_many({})
        else:
            data = self._get_json_data()
            for uid in data["users"]:
                data["users"][uid]["favorites"] = []
            self._save_json_data(data)
        return True
