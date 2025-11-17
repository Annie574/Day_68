from flask import Flask, render_template, request, url_for, redirect, flash, send_from_directory
from werkzeug.security import generate_password_hash, check_password_hash
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column
from sqlalchemy import Integer, String
from flask_login import UserMixin, login_user, LoginManager, login_required, current_user, logout_user

app = Flask(__name__)
app.config['SECRET_KEY'] = 'secret-key-goes-here'

# Login manager create
login_manager = LoginManager()
# Once the actual application object has been created, you can configure it for login with:
login_manager.init_app(app)

# CREATE DATABASE
class Base(DeclarativeBase):
    pass
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///users.db'
db = SQLAlchemy(model_class=Base)
db.init_app(app)

# CREATE TABLE IN DB
class User(db.Model, UserMixin):
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    email: Mapped[str] = mapped_column(String(100), unique=True)
    password: Mapped[str] = mapped_column(String(100))
    name: Mapped[str] = mapped_column(String(1000))


with app.app_context():
    db.create_all()



@login_manager.user_loader
def load_user(user_id):
    return db.get_or_404(User, user_id)

@app.route('/')
def home():
    return render_template("index.html")


@app.route('/register', methods=["POST", "GET"])
def register():
    if request.method == "POST":
        try:
            # Note, email in db is unique so will only have one result.
            db.session.execute(db.select(User).where(User.email==request.form.get("email")))
        except AttributeError:
            # Hashing and salting the password entered by the user
            hashed_password = generate_password_hash(request.form.get("password"), method="pbkdf2:sha256", salt_length=8)

            new_user = User(
                email = request.form.get("email"),
                password = hashed_password,
                name = request.form.get("name")
            )

            db.session.add(new_user)
            db.session.commit()
            # Log in and authenticate user after adding details to database.
            login_user(new_user)

            # Can redirect() and get name from the current_user
            # return render_template('secrets.html', name = new_user.name)
            return redirect(url_for("secrets"))
        else:
            flash("You've already signed up with this email, log in instead!")
            return redirect(url_for('login'))
    return render_template("register.html")
    # # Passing True or False if the user is authenticated.
    # return render_template("register.html", logged_in=current_user.is_authenticated)



@app.route('/login', methods=["POST", "GET"])
def login():
    if request.method == "POST":
        user_to_login = db.session.execute(db.select(User).where(User.email==request.form.get("email"))).scalar()

        try:
            password = user_to_login.password
        except AttributeError:
            flash('User does not exist in database, please try again.')
            return redirect(url_for('login'))
        else:
            # password checker below hashes typed password, no need to do anything
            if check_password_hash(password, request.form.get('password')):
                login_user(user_to_login)
                return redirect(url_for('secrets'))
            else:
                flash('Invalid credentials, please try again.')
                return redirect(url_for('login'))

    return render_template("login.html")


@app.route('/secrets')
@login_required
def secrets():
    return render_template("secrets.html")


@app.route('/logout')
@login_required
def logout():
    logout_user()
    return redirect(url_for('home'))


@app.route('/download')
def download():
    return send_from_directory(
        'static', "files/cheat_sheet.pdf", as_attachment=False
    )


if __name__ == "__main__":
    app.run(debug=True)
