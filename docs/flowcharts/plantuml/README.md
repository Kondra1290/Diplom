# PlantUML-версии блок-схем

В этой папке находятся альтернативные версии 16 блок-схем из родительской папки. Тексты, узлы и связи переносятся из исходников Graphviz без изменения предметной логики.

Для всех связей задана ортогональная трассировка:

```plantuml
skinparam linetype ortho
```

Соответствие форм:

- `diamond` — условие или решение;
- `<<input>>` — ввод или вывод данных (SDL-параллелограмм);
- обычное действие — операция;
- `<<procedure>>` — ссылка на отдельный процесс;
- `<<task>>` — начальный или конечный терминатор.

Исходники `.puml` можно обновить из файлов `.dot` командой:

```powershell
python docs/flowcharts/plantuml/generate_plantuml.py
```

Чтобы одновременно сформировать `.svg` и `.png`, передайте путь к PlantUML JAR:

```powershell
python docs/flowcharts/plantuml/generate_plantuml.py --jar C:\path\to\plantuml.jar
```
