FROM node:latest
WORKDIR /app
COPY . .
RUN npm install
ENV STRIPE_SECRET_KEY=@@BW:STRIPE_LIVE@@
EXPOSE 3000
CMD ["node", "server.js"]
