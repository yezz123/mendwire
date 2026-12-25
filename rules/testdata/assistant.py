import email
import html
import os
import shlex
import subprocess

import httpx
import litellm
import requests
import streamlit as st
from flask import Flask
from langchain_core.tools import tool
from langchain_openai import ChatOpenAI
from markupsafe import Markup
from mcp.server.fastmcp import FastMCP
from openai import OpenAI

from shop.models import Customer, Product

app = Flask(__name__)
server = FastMCP("shop")
client = OpenAI(api_key=os.environ["OPENAI_API_KEY"])
TOOLS = [{"type": "function", "function": {"name": "send_mail"}}]


def ask(question):
    answer = client.chat.completions.create(model="any", messages=[{"role": "user", "content": question}])
    return answer.choices[0].message.content


def works_alone(question):
    command = ask(question)
    # ruleid: python-ai-answer-as-command
    os.system(command)
    answer = client.responses.create(model="any", input=question)
    # ruleid: python-ai-answer-as-command
    exec(answer.output_text)
    # ruleid: python-ai-answer-as-command
    subprocess.run(shlex.split(answer.output_text), check=True)
    # ok: python-ai-answer-as-command
    subprocess.run(["say", answer.output_text], check=True)
    # ok: python-ai-answer-as-command
    os.system("say " + shlex.quote(answer.output_text))


def works_with_a_person(question):
    command = ask(question)
    if not confirm(command):
        return
    # ok: python-ai-answer-as-command
    os.system(command)


def chooses(question):
    answer = client.messages.create(model="any", max_tokens=9, messages=[{"role": "user", "content": question}])
    command = answer.content[0].text
    if command in ["ls", "pwd"]:
        # ok: python-ai-answer-as-command
        os.system(command)


def texts(client, phone):
    sent = client.messages.create(to=phone, body="hello")
    # ok: python-ai-answer-as-command
    os.system(sent.sid)


@tool
def runs(command: str) -> str:
    # ruleid: python-ai-answer-as-command
    return subprocess.run(command, shell=True, capture_output=True, text=True).stdout


@server.tool()
async def waits(host: str, times: int = 1, options: str = "") -> int:
    # ok: python-ai-answer-as-command
    os.system(f"ping -c {times} shop.example")
    # ruleid: python-ai-answer-as-command
    return os.system(f"ping {options} " + shlex.quote(host))


@server.tool()
def looks(db, table):
    # ruleid: python-ai-answer-as-sql
    return db.execute(f"SELECT * FROM {table}").fetchall()


@server.call_tool()
async def calls(name: str, arguments: dict):
    # ruleid: python-ai-answer-as-command
    return subprocess.check_output(arguments["command"], shell=True)


@app.command()
def typed(command: str):
    # ok: python-ai-answer-as-command
    os.system(command)


def report(db, question):
    sql = ChatOpenAI().invoke("Write SQL for " + question).content
    # ruleid: python-ai-answer-as-sql
    db.execute(sql)
    # ok: python-ai-answer-as-sql
    db.execute("INSERT INTO answers VALUES (?)", (sql,))
    # ok: python-ai-answer-as-sql
    db.executor.execute(sql)


def page(question):
    answer = litellm.completion(model="any", messages=[{"role": "user", "content": question}])
    text = answer.choices[0].message.content
    # ruleid: python-ai-answer-as-html
    st.markdown(text, unsafe_allow_html=True)
    # ok: python-ai-answer-as-html
    st.markdown(text)
    # ok: python-ai-answer-as-html
    st.markdown(html.escape(text), unsafe_allow_html=True)
    # ruleid: python-ai-answer-as-html
    return Markup("<p>" + text + "</p>")


def reads_pages(url):
    page = requests.get(url, timeout=9).text
    # ruleid: python-ai-prompt-injection
    client.chat.completions.create(model="any", tools=TOOLS, messages=[{"role": "user", "content": page}])
    messages = [{"role": "system", "content": "Help."}]
    messages.append({"role": "user", "content": f"Sum up {httpx.get(url).text}"})
    # ruleid: python-ai-prompt-injection
    client.messages.create(model="any", max_tokens=9, tools=TOOLS, messages=messages)
    # ok: python-ai-prompt-injection
    client.chat.completions.create(model="any", messages=[{"role": "user", "content": page}])
    prices = requests.get("https://shop.example/prices", timeout=9).text
    # ok: python-ai-prompt-injection
    client.chat.completions.create(model="any", tools=TOOLS, messages=[{"role": "user", "content": prices}])


def reads_mail(raw):
    message = email.message_from_bytes(raw)
    # ruleid: python-ai-prompt-injection
    client.responses.create(model="any", tools=TOOLS, input=message.get_payload())


def tells_too_much(db):
    # ruleid: python-ai-key-in-prompt
    client.responses.create(model="any", input="Log in with " + os.environ["SHOP_PASSWORD"])
    # ok: python-ai-key-in-prompt
    client.responses.create(model="any", input="Use up to " + os.environ["MAX_TOKENS"])
    # ruleid: python-ai-records-in-prompt
    client.responses.create(model="any", input=f"Who buys most? {list(Customer.objects.all())}")
    people = db.execute("SELECT * FROM customers").fetchall()
    # ruleid: python-ai-records-in-prompt
    client.responses.create(model="any", input=f"Who buys most? {people}")
    # ok: python-ai-records-in-prompt
    client.responses.create(model="any", input=f"We have {Customer.objects.all().count()} customers")
    # ok: python-ai-records-in-prompt
    client.responses.create(model="any", input=f"Who buys most? {list(Customer.objects.values('id', 'total'))}")
    # ok: python-ai-records-in-prompt
    client.responses.create(model="any", input=f"Write to {Customer.objects.get(id=1).first_name}")
    # ok: python-ai-records-in-prompt
    client.responses.create(model="any", input=f"What sells best? {list(Product.objects.all())}")
