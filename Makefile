.PHONY: all run check clean
all:
	python3 .dev/build.py build

run:
	python3 .dev/build.py run

check:
	python3 .dev/build.py check

clean:
	cmake --build build --target clean
