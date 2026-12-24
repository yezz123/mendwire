## The map of the code

The tools that start with graph_ read a map of the code, which shows what calls
what. The map can miss code, and a project can hide files from it. So find where
the vulnerable package is used with search_files first. Then use the map for the
code that leads there, and read the lines that it names.

That the map shows nothing proves nothing. Never conclude from it that a project
is not affected.
