"""Script de humo TRANSITORIO de la .

Valida que las 15 tablas se crean (con sus claves foráneas, que `create_all`
resuelve por nombre — si faltara una tabla referenciada, fallaría aquí) y que
se puede insertar y leer un registro de prueba respetando una FK.

Uso (dentro del contenedor):
    docker compose run --rm app python -m scripts.humo_modelos

Es transitorio: una vez validada la Fase 1, puede eliminarse.
"""

from sqlmodel import Session, SQLModel, select

from sgca.core.database import engine, init_db
from sgca.models import Rol, Usuario


def main() -> None:
    init_db()

    n_tablas = len(SQLModel.metadata.tables)
    assert n_tablas == 15, f"esperaba 15 tablas, hay {n_tablas}"

    n_fks = sum(len(t.foreign_keys) for t in SQLModel.metadata.tables.values())

    with Session(engine) as s:
        rol = Rol(name="rol_humo", description="rol de prueba")
        s.add(rol)
        s.commit()
        s.refresh(rol)
        # Inserta un usuario usando la FK role_id -> roles.id.
        s.add(
            Usuario(
                username="humo",
                email="humo@sgca.local",
                password_hash="x",
                role_id=rol.id,
            )
        )
        s.commit()
        leido = s.exec(select(Usuario).where(Usuario.username == "humo")).one()
        assert leido.role_id == rol.id

    print(f"humo OK: {n_tablas} tablas, {n_fks} FKs, insert/lectura correctos")


if __name__ == "__main__":
    main()
